# CALIPSO IPv6 Packet Testing and Kernel Tracing

## Network Setup

Both servers must be connected to the **same VLAN**.

- **Sender server:** Sends a crafted IPv6 packet containing a CALIPSO Hop-by-Hop option.
- **Destination server:** Receives the packet and traces CALIPSO processing using `pwru` and `bpftrace`.
- **Network interface:** `bond0`
- **UDP destination port:** `9999`
- **CALIPSO DOI:** `1`

## 1. Sender Server

### sender.py

```python
#!/usr/bin/env python3
import argparse
import struct

from scapy.all import (
    IPv6, IPv6ExtHdrHopByHop, HBHOptUnknown,
    UDP, Raw, Ether, sendp
)

def calipso_crc(option):
    # Linux lib/crc-ccitt.c: reflected CRC-16, poly 0x8408
    crc = 0xffff
    for b in option:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return (~crc) & 0xffff

def build_calipso_option(doi):
    option = bytearray([
        0x07, 0x08,
        *struct.pack("!I", doi),
        0x00,       # Compartment bitmap length
        0x02,       # Sensitivity level
        0x00, 0x00  # CRC placeholder
    ])

    crc = calipso_crc(option)

    option[8] = crc & 0xff
    option[9] = (crc >> 8) & 0xff

    return bytes(option)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("src", help="Sender IPv6 address")
    parser.add_argument("dst", help="Receiver IPv6 address")
    parser.add_argument("--iface", required=True)
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--doi", type=int, default=1)

    args = parser.parse_args()

    calipso = build_calipso_option(args.doi)

    hbh_option = HBHOptUnknown(
        otype=7,
        optdata=calipso[2:]
    )

    packet = (
        IPv6(src=args.src, dst=args.dst, hlim=64)
        / IPv6ExtHdrHopByHop(options=[hbh_option])
        / UDP(sport=54321, dport=args.port)
        / Raw(load=b"CALIPSO test packet")
    )

    print("Source       :", args.src)
    print("Destination  :", args.dst)
    print("Interface    :", args.iface)
    print("CALIPSO DOI  :", args.doi)
    print("CALIPSO bytes:", calipso.hex())

    # Manually construct Ethernet header.
    eth = Ether(
        src="<source_mac>",
        dst="<destination_mac>",
        type=0x86DD
    )

    frame = eth / packet

    print("\nComplete Ethernet frame:")
    frame.show()

    print("\nSending packet...")
    sendp(frame, iface=args.iface, count=1, verbose=True)


if __name__ == "__main__":
    main()
```

### Execute on Sender

Replace the MAC address placeholders in `sender.py` with the actual sender and destination MAC addresses.

```bash
python3 sender.py <ipv6_source_ip> <ipv6_destination_ip> --iface bond0 --port 9999 --doi 1
```

---

## 2. Destination Server

### pwru

Run the following command on the destination server:

```bash
pwru --filter-ifname bond0 --output-tuple 'ip6 and src host <ipv6_source_ip> and dst host <ipv6_destination_ip>'
```

### bpftrace – calipso.bt

Create a file named `calipso.bt`:

```bpftrace
#!/usr/bin/env bpftrace

/* int ipv6_parse_hopopts(struct sk_buff *skb) : entry point for Hop-by-Hop header */
kprobe:ipv6_parse_hopopts
{
    $skb = (struct sk_buff *)arg0;
    $p   = (uint8 *)($skb->head + $skb->network_header);
    $s   = *(uint64 *)($p + 16);
    $d   = *(uint64 *)($p + 32);

    /*
     * Replace the source and destination values below with the
     * corresponding x86 little-endian 64-bit values for your IPv6 addresses.
     */
    if ($s == 0x30600cfeff085200 &&
        $d == 0x5744adfeff80f0bc &&
        $p[6] == 0) {

        $tp = (uint8 *)($p + 40 + ($p[41] + 1) * 8);
        $dport = ($tp[2] << 8) | $tp[3];

        if ($dport == 9999) {
            @target[arg0] = 1;
            @cur[tid] = arg0;
            printf("[TARGET] ipv6_parse_hopopts ENTER skb=0x%lx\n\n", arg0);
        }
    }
}

/* static bool ip6_parse_tlv(bool hopbyhop, struct sk_buff *skb, int max_count) */
kprobe:ip6_parse_tlv
/@target[arg1]/
{
    printf("[TLV] ip6_parse_tlv ENTER skb=0x%lx hopbyhop=%d max_count=%d\n\n",
           arg1, arg0 & 0xff, (int32)arg2);
}

kretprobe:ip6_parse_tlv
/@cur[tid]/
{
    printf("[TLV] ip6_parse_tlv RETURN=%d skb=0x%lx %s\n\n",
           retval & 0xff, @cur[tid],
           (retval & 0xff) ? "(options ok)" : "(option rejected, skb already freed)");
}

/* bool calipso_validate(const struct sk_buff *skb, const unsigned char *option) */
kprobe:calipso_validate
/@target[arg0]/
{
    $o = (uint8 *)arg1;
    $doi = ($o[2] << 24) | ($o[3] << 16) | ($o[4] << 8) | $o[5];

    printf("============================================\n");
    printf("[CALIPSO] calipso_validate ENTER skb=0x%lx\n", arg0);
    printf("[CALIPSO] option: type=0x%02x len=%d doi=%u cmpt_len=%d level=%d crc=%02x%02x\n",
           $o[0], $o[1], $doi, $o[6], $o[7], $o[8], $o[9]);
    printf("[CALIPSO] bytes : %r\n", buf($o, 10));
    printf("[CALIPSO] Kernel call stack:\n");
    print(kstack);
    printf("============================================\n");
}

kretprobe:calipso_validate
/@cur[tid]/
{
    printf("[CALIPSO] calipso_validate RETURN=%d skb=0x%lx %s\n\n",
           retval & 0xff, @cur[tid],
           (retval & 0xff) ? "(VALID)" : "(INVALID)");
}

/* void icmp6_send(struct sk_buff *skb, u8 type, u8 code, ...) : expected NOT to fire */
kprobe:icmp6_send
/@target[arg0]/
{
    printf("[ICMP6] icmp6_send called type=%d code=%d\n",
           arg1 & 0xff, arg2 & 0xff);
    printf("[ICMP6] Kernel call stack:\n");
    print(kstack);
}

kretprobe:ipv6_parse_hopopts
/@cur[tid]/
{
    printf("[HBH] ipv6_parse_hopopts RETURN=%d skb=0x%lx %s\n\n",
           (int32)retval, @cur[tid],
           (int32)retval < 0
               ? "(ip6_rcv_core: Ip6InHdrErrors++, stop)"
               : "(continue to L4)");
    delete(@cur[tid]);
}

/* the free of our skb */
tracepoint:skb:kfree_skb
/@target[(uint64)args->skbaddr]/
{
    printf("[DROP] Target skb freed skb=0x%lx reason=%d %s\n",
           (uint64)args->skbaddr,
           args->reason,
           args->reason == 10 ? "(SKB_DROP_REASON_IP_INHDR)" : "");
    printf("[DROP] Kernel call stack:\n");
    print(kstack);
    delete(@target[(uint64)args->skbaddr]);
}

END
{
    clear(@target);
    clear(@cur);
}
```

### Execute bpftrace on Destination

```bash
bpftrace calipso.bt
```

---
