// Keep translated labels away from the packet fields, which are always read from the capture.
export const tourText = [
  {
    title: 'Welcome to Txt2Pcap Studio',
    description: 'Build and check packet captures on this device.',
    detail:
      'Try a short lab or start from a template. Studio writes a file, reads it back and checks the packets. It never contacts the addresses in your examples.',
    action: 'Create my first PCAP',
  },
  {
    title: 'Choose a project',
    description: 'Use the default project or keep each experiment separate.',
    detail:
      'Project ZIPs include task settings and original files, which may contain private data. Drafts and recycled tasks stay out of the ZIP. Share a summary for statistics alone.',
    action: 'Open projects',
  },
  {
    title: 'Start from a template',
    description: 'Explore a working example before changing any fields.',
    detail:
      'Try an HTTP GET, a DNS lookup, a ping, a TCP handshake or a Modbus TCP exchange. Copy a template to save your own version in the current project.',
    action: 'Browse templates',
  },
  {
    title: 'Build a session',
    description: 'Start in automatic mode and inspect the nine packets in the HTTP example.',
    detail:
      'Paste a request or edit the response. Refreshing clears temporary changes. Use Ctrl + S to save a draft locally, or turn on autosave. Use test data for credentials.',
    action: 'Open the builder',
  },
  {
    title: 'Create a batch',
    description: 'Use CSV, JSONL or a matrix of parameters.',
    detail:
      'A quick check catches input errors. A full check writes temporary files and reads the packets back. If a row fails, fix it and reuse the verified files from the other rows.',
    action: 'Open batches',
  },
  {
    title: 'Check a capture',
    description: 'Inspect a PCAP or PCAPNG file on this device.',
    detail:
      'Choose temporary inspection to keep a file out of task history. For saved tasks, jump from a finding to the packet, extract frames or compare two sessions.',
    action: 'Check a PCAP',
  },
  {
    title: 'Find saved work',
    description: 'Review files, logs, seeds and reports in task history.',
    detail:
      'Star important tasks to protect them from cleanup. Review the names and sizes before removing anything. Items in the recycle bin still take up space.',
    action: 'Open task history',
  },
  {
    title: 'Learn as you go',
    description: 'Connect packet fields to the protocols that use them.',
    detail:
      'Step through the TCP handshake, trace an HTTP exchange, calculate sequence numbers or try a Wireshark display filter. Some advanced tools and reports are in Chinese.',
    action: 'Explore protocols',
  },
] as const

export const lessonText = {
  http: {
    title: 'HTTP GET',
    label: 'Request path',
    action: 'Which path did the client request after the handshake?',
    answer: (value: string) =>
      'Packets 1–3 establish TCP. Packet 4 carries GET ' +
      value +
      '. Packet 6 contains a simulated 200 OK response. The last three packets close the connection.',
  },
  dns: {
    title: 'DNS lookup',
    label: 'Domain name',
    action: 'Which address does the reply contain?',
    answer: (value: string) =>
      'Packet 1 asks for the address of ' +
      value +
      '. Packet 2 returns the example address 192.0.2.15. No external DNS query was sent.',
  },
  icmp: {
    title: 'Ping',
    label: 'Echo payload',
    action: 'How many bytes are in each echo payload?',
    answer: (value: string) =>
      'The request and reply each carry ' +
      new TextEncoder().encode(value).length +
      ' bytes. Compare the directions, ICMP types and hex values.',
  },
} as const
