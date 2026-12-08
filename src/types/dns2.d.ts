declare module "dns2" {
  interface DnsAnswer {
    name: string;
    type: number;
    class: number;
    ttl: number;
    address?: string;
    data?: string;
    exchange?: string;
    priority?: number;
    ns?: string;
    primary?: string;
    admin?: string;
    serial?: number;
    refresh?: number;
    retry?: number;
    expiration?: number;
    minimum?: number;
  }

  interface DnsResponse {
    answers: DnsAnswer[];
    header?: { id: number; rcode?: number };
  }

  interface DnsOptions {
    nameServers?: string[];
    /** IGNORED by dns2 2.1.0's UDP client — see boundedUdpQuery in utils/dns-resolvers.ts. */
    timeout?: number;
    /** Selects the transport `DNS[resolverProtocol + "Client"]` (default "UDP"). */
    resolverProtocol?: string;
  }

  class DNS {
    constructor(options?: DnsOptions);
    resolve(domain: string, type: string | number): Promise<DnsResponse>;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    static Packet: any;
  }

  export default DNS;
}
