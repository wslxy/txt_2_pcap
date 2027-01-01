"""Turn one supported, complete saved connection into a new editable scenario."""
from __future__ import annotations

import json
import re
import threading
from urllib.parse import unquote_plus

from fastapi import APIRouter
from pydantic import Field, ValidationError

from capture_privacy import sensitive_categories
from packet_engine import MAX_DATAGRAM, MAX_PACKETS, MAX_PAYLOAD, SessionSpec, build_packets
from ..schemas import Name, RequestModel
from ..store import APIError, Store
from .analysis import _read, _select


class Rebuild(RequestModel):
    project_id: Name = "default"
    flow: int = Field(ge=1, le=MAX_PACKETS, default=1, strict=True)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    sanitize: bool = True
    anonymize: bool = False


def _unsupported(reason: str):
    raise APIError(422, "UNSUPPORTED_EDIT", reason + "。可返回时间线检查或导出原始帧。")


_SECRET = re.compile(r"password|passwd|passcode|passphrase|secret|authorization|token|cookie|session|apikey|authkey|credential|^pwd$", re.I)


def _secret(name: str) -> bool:
    return bool(_SECRET.search(re.sub(r"[^a-z0-9]", "", name.lower())))


def _clean_json(data):
    if isinstance(data, list):
        return [_clean_json(item) for item in data]
    if isinstance(data, dict):
        return {k: "[removed]" if _secret(k) else _clean_json(v) for k, v in data.items()}
    if isinstance(data, str) and sensitive_categories(unquote_plus(data).encode()):
        return "[removed]"
    return data


def _body(text: str, content_type: str, changes: set[str]) -> str:
    if not text:
        return text
    try:
        if 'json' in content_type or text.lstrip().startswith(('{', '[')):
            obj = json.loads(text)
            masked = _clean_json(obj)
            if obj != masked:
                changes.add("已替换 JSON 凭据字段")
                text = json.dumps(masked, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            return text
        elif 'urlencoded' in content_type:
            keep = [item for item in text.split('&') if not _secret(unquote_plus(item.partition('=')[0]))]
            if '&'.join(keep) != text:
                changes.add("已移除表单凭据字段")
                text = '&'.join(keep)
    except (ValueError, RecursionError):
        changes.add("无法安全解析正文，已清空")
        return ''
    if sensitive_categories(unquote_plus(text).encode()):
        changes.add("含疑似敏感字段的正文已清空")
        return ''
    return text


def _http(data: bytes, reverse: bool, options: Rebuild, changes: set[str], *, head_response=False) -> dict:
    head, sep, content = data.partition(b'\r\n\r\n')
    if not sep:
        _unsupported("缺少 HTTP 首部结束标记")
    try:
        first, *headers = head.decode('utf8').split('\r\n')
        text = content.decode('utf8')
    except UnicodeDecodeError:
        _unsupported("HTTP 编辑仅接受 UTF-8 明文")
    fields, kept, host, media = {}, [], '', ''
    for line in headers:
        name, delim, value = line.partition(':')
        key = name.lower()
        if not delim or not name.strip() or key in {'upgrade','transfer-encoding'}:
            _unsupported("暂不编辑升级、分块或首部不完整的会话")
        if key == 'content-encoding' and value.strip().lower() != 'identity':
            _unsupported("请先在外部解压 HTTP 正文")
        if key == 'content-length':
            if reverse and not content and (head_response or first.startswith(('HTTP/1.0 304 ', 'HTTP/1.1 304 ')) or first in ('HTTP/1.0 304','HTTP/1.1 304')):
                changes.add('HEAD 或 304 响应无正文，新样本不会沿用原资源的声明长度')
                continue
            if not value.strip().isdigit() or len(value.strip()) > 10 or int(value.strip()) != len(content):
                _unsupported("正文长度与 HTTP 声明不一致")
            continue
        if key == 'host' and not reverse:
            if host:
                _unsupported("请求含多个 Host")
            host = value.strip()
            continue
        if key == 'content-type':
            media = value.lower()
        if options.sanitize and (_secret(name) or key in {'referer','location','proxy-authenticate','www-authenticate'}
                                 or sensitive_categories(line.encode())):
            changes.add("已移除凭据、Cookie 或疑似敏感首部")
            continue
        if not options.anonymize:
            kept.append(line)
    if options.anonymize:
        text = ''
    elif options.sanitize:
        text = _body(text, media, changes)
    if reverse:
        version, code, *_ = first.split(' ')
        if not code.isdigit() or not 200 <= int(code) <= 599:
            _unsupported("不支持临时响应或无效的 HTTP 状态码")
        fields['response_status'] = int(code)
        if not options.anonymize and not (options.sanitize and sensitive_categories(first.encode())):
            kept.insert(0, first)
    else:
        method, target, version = first.split(' ')
        if options.anonymize:
            target, host = '/sample', 'example.test'
        elif options.sanitize:
            if '?' in target or '#' in target:
                target = re.split('[?#]', target, maxsplit=1)[0] or '/'
                changes.add("已去掉 URL 查询串和片段")
            if '@' in target or '@' in host or sensitive_categories(unquote_plus(target).encode()):
                target, host = '/sample', 'example.test'
                changes.add('已替换疑似含标识的请求目标')
        fields.update(method=method, url=target, host=host)
        if version == 'HTTP/1.0':
            kept.insert(0, ' '.join((method, target, version)))
    side = 'response' if reverse else 'request'
    fields[side + '_headers'] = '\n'.join(kept)
    fields[side + '_body'] = text
    return fields


def _make_scenario(info, flow, streams, options: Rebuild) -> dict:
    first = flow.first
    if not info['subset_ready'] or (first['src'], first['sport']) == (first['dst'], first['dport']):
        _unsupported('存在无法归属的分片或通信方向不明确')
    transport = flow.transport
    if transport not in ('TCP', 'UDP'):
        _unsupported('目前可编辑 HTTP/1.x、TCP 和 UDP 会话')
    if transport == 'TCP' and (None in flow.starts or flow.reset or len(flow.fin) != 2 or
                               flow.frames[-1]['flags'] != 'A' or not first['flags'].startswith('S')):
        _unsupported('需要握手和正常关闭过程完整的 TCP 连接')
    if transport == 'UDP' and (len(streams[0].datagram_ends) != 1 or len(streams[1].datagram_ends) > 1):
        _unsupported('请选择一条 UDP 请求和至多一条响应')
    if any(flow.chunks[i] and not s.data and transport == 'TCP' for i, s in enumerate(streams)):
        _unsupported('载荷有缺口或冲突，无法重组')
    limit = MAX_DATAGRAM if transport == 'UDP' else MAX_PAYLOAD
    if any(len(s.data) > limit for s in streams):
        _unsupported(f'单方向可编辑内容上限为 {limit} 字节')
    layers = first['layers']
    changed = set()
    fields = dict(protocol=transport.lower(), capture_profile='lan', request_body='', response_body='',
                  client_ip=first['src'], server_ip=first['dst'], client_port=first['sport'], server_port=first['dport'],
                  ttl=flow.overview()['ttl'] or 64, reply=bool(streams[1].datagram_ends) if transport == 'UDP' else True)
    if 'Ethernet' in layers:
        fields.update(client_mac=layers['Ethernet']['src'], server_mac=layers['Ethernet']['dst'])
    else:
        changed.add('回环链路将改为示例以太网地址')
    if 'VLAN' in layers:
        fields.update(vlan=layers['VLAN']['id'], vlan_priority=layers['VLAN']['priority'])
    if options.anonymize:
        v6 = ':' in first['src']
        fields.update(client_ip='2001:db8::1' if v6 else '192.0.2.1', server_ip='2001:db8::2' if v6 else '198.51.100.2',
                      client_mac='02:00:00:00:00:01', server_mac='02:00:00:00:00:02', vlan=None, vlan_priority=0,
                      client_port=49152, server_port=80 if transport=='TCP' else 9000)
        changed.add('使用文档示例地址和端口，去掉 VLAN、自定义首部与原始正文')
    messages = info['selected']['messages']
    if transport == 'TCP' and (messages or streams[1].data.startswith(b'HTTP/') or b' HTTP/1.' in streams[0].data[:8192]):
        if any(m['interim'] or m['round'] != 1 for m in messages):
            _unsupported('请先选取单轮、无临时响应的 HTTP 会话')
        fields.update(protocol='http', http_mode='pair' if all(s.data for s in streams) else
                      ('request' if streams[0].data else 'response'))
        for i, stream in enumerate(streams):
            if not stream.data:
                continue
            if not any(m['direction'] == ('c2s','s2c')[i] and m['end'] == len(stream.data) for m in messages):
                _unsupported('HTTP 消息解析不完整')
            fields.update(_http(stream.data, bool(i), options, changed, head_response=fields.get('method')=='HEAD'))
    else:
        for side, stream in zip(('request', 'response'), streams, strict=True):
            if stream.data.startswith((b'\x16\x03', b'\x17\x03')):
                _unsupported('不支持编辑 TLS 加密会话')
            if options.anonymize or options.sanitize and sensitive_categories(stream.data):
                changed.add('原始载荷已清空')
                continue
            try:
                value = stream.data.decode('utf8')
                if any(ord(c)<32 and c not in '\r\n\t' for c in value):
                    raise ValueError
                fields[side+'_body'] = value
            except ValueError:
                if options.sanitize:
                    changed.add('不可识别的二进制载荷已清空。需保留时请在本机确认使用原文')
                else:
                    fields[side+'_hex'] = stream.data.hex()
    spec = SessionSpec.model_validate(fields)
    build_packets(spec)
    return {'scenario': spec.model_dump(mode='json'), 'changes': sorted(changed), 'flow': flow.id,
            'transport': transport, 'sha256': info['sha256']}


def register_rebuild(api: APIRouter, store: Store):
    slots = threading.BoundedSemaphore(2)

    @api.post('/tasks/{task_id}/rebuild')
    def recover(task_id: str, body: Rebuild):
        """Extract an editable offline copy. Never modify the uploaded file or persist a draft implicitly."""
        with slots, store.hold_files(task_id):
            task = store.get_task(task_id, include_report=False)
            if task['project_id'] != body.project_id:
                raise APIError(404, 'NOT_FOUND', '当前项目中没有该任务')
            if task['status'] != 'success' or task.get('wire_status') == 'failed':
                _unsupported('原文件未通过结构或协议验证')
            info, flows = _read(store, task_id, body.project_id, body.sha256)
            if body.flow > len(flows):
                raise APIError(404, 'FLOW_NOT_FOUND', '请选择当前文件中的会话')
            streams = _select(info, flows, body.flow, 1)
            try:
                return _make_scenario(info, flows[body.flow-1], streams, body)
            except (ValueError, ValidationError, OverflowError, UnicodeError) as exc:
                raise APIError(422, 'UNSUPPORTED_EDIT', '该会话超出可编辑范围，请检查首部、编码和长度') from exc
