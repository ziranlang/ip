// Generated from the ZX01 image descriptor table.
export interface Datagram {
  host: string;
  port: number;
  start: number;
}

export interface Message {
  code: number;
  host: string;
  port: number;
  size: number;
}

export declare function readDatagram(arg0: Uint8Array): Datagram;

export declare function datagram(
  arg0: string,
  arg1: number,
  arg2: Uint8Array
): Uint8Array;

export declare function readMessage(arg0: Uint8Array): Message | null;

export declare function message(arg0: number, arg1: string, arg2: number): Uint8Array;

export declare function login(arg0: string, arg1: string): Uint8Array;

export declare function readGreeting(arg0: Uint8Array): Uint8Array | null;

export declare function greeting(arg0: number[]): Uint8Array;
