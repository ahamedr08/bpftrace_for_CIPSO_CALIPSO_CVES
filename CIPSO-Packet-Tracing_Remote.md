# CIPSO Packet Tracing Using bpftrace and pwru

## 1. Sender Server

Create a Python script named `send_cipso.py` on the sender server.

### send_cipso.py

```python
from scapy.all import IP, TCP, IPOption, send

SRC = "<source_ip>"
DST = "<dest_ip>"

# CIPSO option, DOI 1, bitmap tag
cipso = bytes.fromhex(
    "86 0a 00 00 00 01 01 04 00 00"
)

packet = (
    IP(src=SRC, dst=DST,
       options=[IPOption(cipso)]) /
    TCP(sport=45000, dport=8080,
        flags="S", seq=1000)
)

print("Sending exactly one TCP SYN with CIPSO option")
packet.show2()

send(packet, count=1, verbose=True)
```

### Send the packet

```bash
python3 send_cipso.py
```

## 2. Destination Server – bpftrace

Create a file named `cipso_trace.bt` on the destination server.

### cipso_trace.bt

```c
/* Identify the target packet */
/*
* Replace the source and destination values below with the
* corresponding x86 little-endian 64-bit values for your IPv4 addresses.
*/
kprobe:ip_options_compile
{
    $skb = (struct sk_buff *)arg2;
    $iph = (struct iphdr *)((uint64)$skb->head +
                             $skb->network_header);

    $th = (struct tcphdr *)((uint64)$iph +
                             ($iph->ihl * 4));

    if ($iph->version == 4 &&
        $iph->protocol == 6 &&
        $iph->saddr == 0x023a860a &&
        $iph->daddr == 0x951a860a &&
        $th->dest == 0x901f)
    {
        @target[(uint64)$skb] = 1;
        @opt_tid[tid] = (uint64)$skb;

        printf("\n[TARGET] ip_options_compile ENTER skb=%p\n", $skb);
    }
}

/* IPv4 options compilation return */
kretprobe:ip_options_compile
/@opt_tid[tid]/
{
    printf("[OPTIONS] ip_options_compile RETURN=%d skb=%p\n",
           retval, @opt_tid[tid]);

    delete(@opt_tid[tid]);
}

/* CIPSO validation entry and kernel call stack */
kprobe:cipso_v4_validate
/@target[(uint64)arg0]/
{
    @cipso_tid[tid] = (uint64)arg0;

    printf("\n============================================\n");
    printf("[CIPSO] cipso_v4_validate ENTER skb=%p\n", arg0);
    printf("[CIPSO] Kernel call stack:\n");
    printf("%s\n", kstack);
    printf("============================================\n");
}

/* CIPSO validation return */
kretprobe:cipso_v4_validate
/@cipso_tid[tid]/
{
    printf("[CIPSO] cipso_v4_validate RETURN=%d skb=%p\n",
           retval, @cipso_tid[tid]);

    delete(@cipso_tid[tid]);
}

/* TCP receive */
kprobe:tcp_v4_rcv
/@target[(uint64)arg0]/
{
    printf("\n[TCP] tcp_v4_rcv ENTER skb=%p\n", arg0);
    printf("[TCP] Kernel call stack:\n");
    printf("%s\n", kstack);
}

/* ICMP generation */
kprobe:__icmp_send
{
    printf("\n[ICMP] __icmp_send called\n");
    printf("[ICMP] Kernel call stack:\n");
    printf("%s\n", kstack);
}

/* Packet release */
kprobe:kfree_skb_reason
/@target[(uint64)arg0]/
{
    printf("\n[DROP] Target skb freed skb=%p reason=%d\n",
           arg0, arg1);

    printf("[DROP] Kernel call stack:\n");
    printf("%s\n", kstack);

    delete(@target[(uint64)arg0]);
}
```

### Run bpftrace

```bash
bpftrace cipso_trace.bt
```

## 3. Destination Server – pwru

Run the following command on the destination server to trace the packet and identify where it is dropped in the Linux kernel networking stack.

```bash
pwru --filter-ifname bond0 \
     --output-tuple \
     'src host <source_ip> and dst host <destination_ip> and tcp dst port 8080'
```

Replace:
- `<source_ip>` with the sender server IP address.
- `<destination_ip>` with the destination server IP address.

## 4. Execute the Test

1. Start `bpftrace cipso_trace.bt` on the destination server.
2. Start the pwru command on the destination server.
3. Execute `python3 send_cipso.py` on the sender server.
4. Observe the packet-processing path and packet-drop information from both tracing tools.
