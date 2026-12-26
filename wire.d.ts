// Generated from the ZX01 image descriptor table.
export declare const Wire: {
  dns: (arg0: string, arg1: number, arg2: number) => string | null;
  mdns: (arg0: string, arg1: number) => string | null;
  doh: (arg0: string, arg1: number) => string | null;
  answer: (arg0: string, arg1: number, arg2: number) => string | null;
  mqtt: (arg0: string, arg1: string, arg2: boolean) => string | null;
  ntp: (arg0: string) => string | null;
  stun: (arg0: string) => string | null;
  turn: (arg0: string) => string | null;
  ssh: (arg0: string) => string | null;
  sftp: (arg0: number) => string | null;
  smtp: (arg0: string) => string | null;
  pop3: (arg0: string) => string | null;
  imap: (arg0: string) => string | null;
};
