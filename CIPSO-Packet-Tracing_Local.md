# CIPSOv4 Packet Tracing – Single Server

## 1. Sender (`sender.c`)

```c
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <sys/socket.h>

static uint16_t checksum(const void *data, size_t len) {
    uint32_t sum = 0;
    const uint16_t *ptr = (const uint16_t *)data;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(const uint8_t *)ptr;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static uint16_t udp_checksum(const struct iphdr *ip, const struct udphdr *udp,
                             const uint8_t *payload, size_t payload_len) {
    uint32_t sum = 0;
    sum += (ip->saddr >> 16) & 0xFFFF;
    sum += ip->saddr & 0xFFFF;
    sum += (ip->daddr >> 16) & 0xFFFF;
    sum += ip->daddr & 0xFFFF;
    sum += htons(IPPROTO_UDP);
    sum += udp->len;

    const uint16_t *ptr = (const uint16_t *)udp;
    for (size_t i = 0; i < sizeof(struct udphdr) / 2; i++) {
        sum += ptr[i];
    }

    ptr = (const uint16_t *)payload;
    size_t rem = payload_len;
    while (rem > 1) {
        sum += *ptr++;
        rem -= 2;
    }
    if (rem == 1) {
        sum += *(const uint8_t *)ptr;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <src_ip> <dst_ip>\n", argv[0]);
        return 1;
    }

    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        perror("socket(SOCK_RAW)");
        return 1;
    }

    unsigned char packet[512] = {0};

    /* 1. IPv4 Header (20 bytes base + 12 bytes CIPSO = 32 bytes, IHL = 8) */
    struct iphdr *ip = (struct iphdr *)packet;
    ip->ihl      = 8;
    ip->version  = 4;
    ip->tos      = 0;
    ip->id       = htons(12345);
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->protocol = IPPROTO_UDP;
    if (inet_pton(AF_INET, argv[1], &ip->saddr) != 1 ||
        inet_pton(AF_INET, argv[2], &ip->daddr) != 1) {
        fprintf(stderr, "Invalid IPv4 address format\n");
        close(fd);
        return 1;
    }

    /* 2. CIPSOv4 Tag Type 1 Option (11 bytes + 1 byte IPOPT_END = 12 bytes) */
    unsigned char cipso_opt[12] = {
        0x86,                   /* Byte 0: Option Type = CIPSO (134) */
        0x0b,                   /* Byte 1: Option Length = 11 bytes */
        0x00, 0x00, 0x00, 0x01, /* Bytes 2-5: DOI = 1 */
        0x01,                   /* Byte 6: Tag Type = 1 (Bit-mapped) */
        0x05,                   /* Byte 7: Tag Length = 5 bytes */
        0x02,                   /* Byte 8: Sensitivity Level = 2 */
        0x80, 0x00,             /* Bytes 9-10: Category Bitmap (Category 0 set) */
        0x00                    /* Byte 11: End of Option List (IPOPT_END) */
    };
    size_t ip_hdr_len = sizeof(struct iphdr) + sizeof(cipso_opt);
    memcpy(packet + sizeof(struct iphdr), cipso_opt, sizeof(cipso_opt));

    /* 3. UDP Header + Payload */
    const char *payload = "CIPSO raw packet test";
    size_t payload_len = strlen(payload);

    struct udphdr *udp = (struct udphdr *)(packet + ip_hdr_len);
    udp->source = htons(54321);
    udp->dest   = htons(9999);
    udp->len    = htons(sizeof(struct udphdr) + payload_len);
    udp->check  = 0;

    memcpy(packet + ip_hdr_len + sizeof(struct udphdr), payload, payload_len);

    size_t total_len = ip_hdr_len + sizeof(struct udphdr) + payload_len;
    ip->tot_len = htons(total_len);
    ip->check   = 0;
    ip->check   = checksum(ip, ip_hdr_len);
    udp->check  = udp_checksum(ip, udp, (const uint8_t *)payload, payload_len);

    /* sin_port MUST be 0 for SOCK_RAW on Linux */
    struct sockaddr_in dst = {
        .sin_family      = AF_INET,
        .sin_port        = 0,
        .sin_addr.s_addr = ip->daddr,
    };

    if (sendto(fd, packet, total_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        perror("sendto");
        close(fd);
        return 1;
    }

    printf("Transmitted %zu-byte IPv4+CIPSO packet (%s -> %s)\n", total_len, argv[1], argv[2]);
    fflush(stdout);
    close(fd);
    return 0;
}
```

## 2. Receiver (`receiver.c`)

```c
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <sys/socket.h>

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (fd < 0) {
        perror("socket(AF_PACKET)");
        return 1;
    }

    printf("Listening at Layer 2 (AF_PACKET) for CIPSOv4 UDP/9999 packets...\n");

    unsigned char buf[2048];
    while (1) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))) {
            continue;
        }

        struct iphdr *ip = (struct iphdr *)(buf + sizeof(struct ethhdr));
        if (ip->version != 4 || ip->protocol != IPPROTO_UDP || ip->ihl <= 5) {
            continue;
        }

        size_t ip_hdr_len = ip->ihl * 4;
        if (n < (ssize_t)(sizeof(struct ethhdr) + ip_hdr_len + sizeof(struct udphdr))) {
            continue;
        }

        struct udphdr *udp = (struct udphdr *)((uint8_t *)ip + ip_hdr_len);
        if (ntohs(udp->dest) != 9999) {
            continue;
        }

        uint8_t *opts = (uint8_t *)ip + sizeof(struct iphdr);
        size_t opt_len = ip_hdr_len - sizeof(struct iphdr);

        if (opts[0] == 0x86 && opt_len >= 11) {
            uint32_t doi     = ntohl(*(uint32_t *)(opts + 2));
            uint8_t tag_type = opts[6];
            uint8_t tag_len  = opts[7];
            uint8_t level    = opts[8];
            uint16_t cats    = ntohs(*(uint16_t *)(opts + 9));

            char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ip->saddr, src, sizeof(src));
            inet_ntop(AF_INET, &ip->daddr, dst, sizeof(dst));

            size_t payload_offset = sizeof(struct ethhdr) + ip_hdr_len + sizeof(struct udphdr);
            size_t payload_len = (n > (ssize_t)payload_offset) ? (n - payload_offset) : 0;

            printf("Captured CIPSOv4 packet: %s -> %s | DOI=%u TagType=%u TagLen=%u Level=%u Cats=0x%04x | Payload='%.*s'\n",
                   src, dst, doi, tag_type, tag_len, level, cats,
                   (int)payload_len, (char *)(buf + payload_offset));
            break;
        }
    }

    close(fd);
    return 0;
}
```

## 3. Compile

```bash
gcc -O2 -Wall sender.c -o sender
gcc -O2 -Wall receiver.c -o receiver
```

## 4. Run Sender and Receiver

```bash
unshare -Urn bash -c '
  ip link set lo up
  timeout 3 ./receiver &
  RX_PID=$!
  sleep 0.3
  ./sender 127.0.0.1 127.0.0.1
  wait $RX_PID
'
```

## 5. Trace Using pwru

Run in another terminal in the same network namespace:

```bash
pwru --output-tuple 'host 127.0.0.1 and udp port 9999'
```

## 6. Trace Using bpftrace

Create `cipso_local_trace.bt`:

```bpftrace
#!/usr/bin/env bpftrace

BEGIN
{
    printf("Tracing CIPSO packets: 127.0.0.1 -> 127.0.0.1\n");
}

/*
 * ip_options_compile:
 * arg0 = net
 * arg1 = ip_options
 * arg2 = skb
 */
kprobe:ip_options_compile
{
    $skb = (struct sk_buff *)arg2;
    $iph = (struct iphdr *)((uint64)$skb->head +
                             $skb->network_header);

    if ($iph->version == 4 &&
        $iph->saddr == 0x0100007f &&
        $iph->daddr == 0x0100007f)
    {
        @target[tid] = 1;

        printf("\n[IP_OPTIONS] ENTER tid=%d skb=%p\n", tid, $skb);
        printf("[IP_OPTIONS] Call stack:\n%s\n", kstack);
    }
}

kretprobe:ip_options_compile
/@target[tid]/
{
    printf("[IP_OPTIONS] RETURN tid=%d retval=%d\n", tid, retval);
    delete(@target[tid]);
}

/* CIPSO validation */
kprobe:cipso_v4_validate
/@target[tid]/
{
    printf("\n[CIPSO_VALIDATE] ENTER tid=%d\n", tid);
    printf("[CIPSO_VALIDATE] arg0=%p arg1=%p arg2=%p\n",
           arg0, arg1, arg2);
    printf("[CIPSO_VALIDATE] Call stack:\n%s\n", kstack);
}

kretprobe:cipso_v4_validate
/@target[tid]/
{
    printf("[CIPSO_VALIDATE] RETURN tid=%d retval=%d\n", tid, retval);
}

/* CIPSO option deletion */
kprobe:cipso_v4_delopt
/@target[tid]/
{
    printf("\n[CIPSO_DELOPT] CALLED tid=%d\n", tid);
    printf("[CIPSO_DELOPT] Call stack:\n%s\n", kstack);
}

/* TCP receive */
kprobe:tcp_v4_rcv
/@target[tid]/
{
    printf("\n[TCP] tcp_v4_rcv ENTER tid=%d skb=%p\n", tid, arg0);
    printf("[TCP] Call stack:\n%s\n", kstack);
}

/* ICMP generation */
kprobe:__icmp_send
/@target[tid]/
{
    printf("\n[ICMP] __icmp_send called tid=%d\n", tid);
    printf("[ICMP] Call stack:\n%s\n", kstack);
}

END
{
    clear(@target);
}
```

Run:

```bash
bpftrace cipso_local_trace.bt
```
