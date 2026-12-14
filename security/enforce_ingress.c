/* Inbound connection block for ONE source address on a local TCP port (milestone: port 22).

   A separate BCC BPF LSM program from enforce.c: it is compiled, loaded and attached on its own, so a
   failure here leaves the outbound blocker (enforce.c) untouched. It has one hook:

   - inet_conn_request: called when a SYN for a listening socket has been accepted into a connection
     request. A non-zero return drops that SYN silently (the remote side sees a timeout, no reset).
     Connections that are already established are not affected.

   The map is keyed {source IPv4 address, local port}. An entry carries an absolute expiry in
   CLOCK_BOOTTIME nanoseconds; the hook checks it, so an expired entry allows the connection even
   before user space removes it. An empty or expired map never denies. The program is not pinned: it
   disappears with the process that loaded it, and so does every block.

   Compile with -DLINXAI_INGRESS_OBSERVE_ONLY=1 to count what WOULD be denied without ever denying
   (used by scripts/lab/vm/ingress-observe-check.sh).

   UNCOMPILED on a real kernel as of 15 December 2026; see docs/evidence/autoblock-2026-12-15/. */
#include <uapi/linux/in.h>
#include <linux/errno.h>
#include <linux/ip.h>
#include <linux/skbuff.h>
#include <net/sock.h>
#include <net/request_sock.h>

struct ikey_t { u32 addr; u16 port; u16 pad; };   /* addr: network byte order (as in enforce.c); port: host order */
struct ivalue_t { u64 expires_ns; u64 token; };
BPF_HASH(iblocks, struct ikey_t, struct ivalue_t, 64);
BPF_HASH(idenied, struct ikey_t, u64, 64);

/* Preserve a previous LSM denial. The remote address is read from the SYN's own IPv4 header, not from
   the request socket: a dual-stack (AF_INET6) listener receives IPv4 SYNs too, and its request socket then
   reports the listener's family. Only IPv4 SYNs are decided; anything else passes. */
LSM_PROBE(inet_conn_request, struct sock *sk, struct sk_buff *skb, struct request_sock *req, int ret) {
    if (ret) return ret;
    if (!skb || !req) return 0;
    unsigned char *head = skb->head;
    u16 network = skb->network_header;
    struct iphdr iph = {};
    bpf_probe_read_kernel(&iph, sizeof(iph), head + network);
    if (iph.version != 4) return 0;
    struct ikey_t key = {};
    key.addr = iph.saddr;
    key.port = req->__req_common.skc_num;           /* local port, host byte order */
    struct ivalue_t *value = iblocks.lookup(&key);
    if (!value || bpf_ktime_get_boot_ns() >= value->expires_ns) return 0;
    idenied.increment(key);
#ifdef LINXAI_INGRESS_OBSERVE_ONLY
    return 0;
#else
    return -EPERM;
#endif
}
