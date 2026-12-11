#include <uapi/linux/in.h>
#include <uapi/linux/in6.h>
#include <linux/errno.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <net/sock.h>
#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif
struct key_t { u32 uid; u32 addr; u16 port; u16 pad; };
struct value_t { u64 expires_ns; u64 token; };
BPF_HASH(blocks, struct key_t, struct value_t, 64);
BPF_HASH(denied, struct key_t, u64, 64);

/* One scoped IPv4 TCP decision for every way a stream socket can start a connection:
   - IPv4 TCP and MPTCP sockets (MPTCP subflows are opened inside the kernel without
     this hook, so the MPTCP socket's own connect is the only place to decide);
   - IPv6 sockets addressing an IPv4-mapped peer (::ffff:a.b.c.d reaches the same IPv4
     target, and detection already reports it as that IPv4 address).
   Native IPv6 targets are outside the IPv4-only policy scope. Empty/expired maps never deny. */
static __always_inline int decide(u16 protocol, void *address, int addrlen) {
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_MPTCP) return 0;
    if (!address || addrlen < (int)sizeof(struct sockaddr_in)) return 0;
    u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), address);
    struct key_t key = {};
    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        bpf_probe_read_kernel(&sin, sizeof(sin), address);
        key.addr = sin.sin_addr.s_addr;
        key.port = __builtin_bswap16(sin.sin_port);
    } else if (family == AF_INET6) {
        if (addrlen < (int)sizeof(struct sockaddr_in6)) return 0;
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
        u32 *words = sin6.sin6_addr.in6_u.u6_addr32;
        /* ::ffff:0:0/96, compared in network byte order on this little-endian target. */
        if (words[0] || words[1] || words[2] != 0xffff0000) return 0;
        key.addr = words[3];
        key.port = __builtin_bswap16(sin6.sin6_port);
    } else {
        return 0;
    }
    key.uid = bpf_get_current_uid_gid() & 0xffffffff;
    struct value_t *value = blocks.lookup(&key);
    if (!value || bpf_ktime_get_boot_ns() >= value->expires_ns) return 0;
    denied.increment(key);
    return -EPERM;
}

/* Preserve previous LSM decisions. */
LSM_PROBE(socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret) {
    if (ret) return ret;
    /* Restrict to stream sockets, not UDP or other socket types. */
    if (sock->type != SOCK_STREAM || !sock->sk) return 0;
    return decide(sock->sk->sk_protocol, address, addrlen);
}

/* TCP Fast Open (sendto/sendmsg with MSG_FASTOPEN) starts a connection from the send path
   without calling socket_connect. Any stream send that carries a destination address is
   decided the same way; ordinary sends on connected sockets carry no address and return early. */
LSM_PROBE(socket_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret) {
    if (ret) return ret;
    if (sock->type != SOCK_STREAM || !sock->sk) return 0;
    void *name = msg->msg_name;
    if (!name) return 0;
    return decide(sock->sk->sk_protocol, name, msg->msg_namelen);
}
