/* pcscf_helper.c - standalone eBPF QMI P-CSCF helper proxy daemon

 1. Attach bpf k(ret)probes to smd_pkt_read/smd_pkt_write

 2. Bind to /dev/socket/pcscfd socket and listen for requests from radio HAL

 3. Poll for bpf_ringbuf events

 4. Wake up, extract P-CSCF from bpf_ringbuf and cache it

 5. Send known P-CSCF in reply to incoming requests from socket

 Idea: acroreiser
 Assisted-by: Gemini 4 Hydrogen

 Part of hammerhead (Nexus 5) device tree,
 2026, December, 6
*/
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#ifndef __NR_bpf
# ifdef __arm__
#  define __NR_bpf 386
# endif
#endif

#ifndef __NR_perf_event_open
# ifdef __arm__
#  define __NR_perf_event_open 364
# endif
#endif

#define BPF_MAP_CREATE       0
#define BPF_PROG_LOAD        5
#define BPF_PROG_TYPE_KPROBE 2
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_PSEUDO_MAP_FD    1

#define PERF_TYPE_TRACEPOINT   2
#define PERF_EVENT_IOC_ENABLE  0x2400
#define PERF_EVENT_IOC_SET_BPF 0x40042408

#define RB_BUSY_BIT    (1U << 31)
#define RB_DISCARD_BIT (1U << 30)
#define RB_HDR_SZ      8

#define MAX_QMI_LEN  512
#define MAX_WAITERS  16

struct my_bpf_insn {
    uint8_t  code;
    uint8_t  dst_reg : 4;
    uint8_t  src_reg : 4;
    int16_t  off;
    int32_t  imm;
};

struct my_bpf_map_def {
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
};

union my_bpf_attr {
    struct {
        uint32_t map_type;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        uint32_t map_flags;
    } map_create;
    struct {
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
    } prog_load;
    uint8_t pad[128];
};

struct my_perf_event_attr {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t sample_period;
    uint64_t sample_type;
    uint64_t read_format;
    uint64_t flags;
    uint8_t  pad[56];
};

struct qmi_event {
    uint32_t pid;
    uint32_t len;
    uint8_t  client;
    uint8_t  kind;
    uint8_t  pad[6];
    uint8_t  data[MAX_QMI_LEN];
};

struct map_entry {
    uint32_t offset;
    int      fd;
};

struct waiter {
    int      fd;
    int      parsed;
    char     buf[64];
    int      len;
    uint64_t deadline_ms;
};

static volatile sig_atomic_t g_stop = 0;
static char g_tracefs[64] = "/sys/kernel/debug/tracing";
static int  g_verbose = 0;

static char g_last_pcscf[256] = {0};
static int  g_fresh = 0;
static struct waiter g_waiters[MAX_WAITERS];

static void on_sig(int s) { (void)s; g_stop = 1; }

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int sys_bpf(int cmd, union my_bpf_attr *attr, size_t size)
{
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

static int sys_perf_event_open(struct my_perf_event_attr *attr, pid_t pid,
                               int cpu, int group_fd, unsigned long flags)
{
    return (int)syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
}

static uint32_t get_kernel_version(void)
{
    struct utsname u;
    int a = 0, b = 0, c = 0;
    if (uname(&u) == 0) {
        sscanf(u.release, "%d.%d.%d", &a, &b, &c);
        if (c > 255) c = 255;
    }
    return (uint32_t)((a << 16) | (b << 8) | c);
}

static uint8_t *read_file(const char *path, size_t *out_sz)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size <= 0) {
        close(fd);
        return NULL;
    }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (!buf) { close(fd); return NULL; }
    ssize_t n = read(fd, buf, (size_t)st.st_size);
    close(fd);
    if (n != st.st_size) { free(buf); return NULL; }
    *out_sz = (size_t)st.st_size;
    return buf;
}

static void detect_tracefs(void)
{
    if (access("/sys/kernel/tracing/kprobe_events", W_OK) == 0)
        snprintf(g_tracefs, sizeof(g_tracefs), "/sys/kernel/tracing");
    else
        snprintf(g_tracefs, sizeof(g_tracefs), "/sys/kernel/debug/tracing");
}

static int write_kprobe_event(const char *line)
{
    char path[128];
    snprintf(path, sizeof(path), "%s/kprobe_events", g_tracefs);
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0) return -1;
    ssize_t n = write(fd, line, strlen(line));
    close(fd);
    return (n > 0) ? 0 : -1;
}

static int read_kprobe_id(const char *ev_name)
{
    char path[160], buf[32];
    snprintf(path, sizeof(path), "%s/events/kprobes/%s/id", g_tracefs, ev_name);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return atoi(buf);
}

static int attach_kprobe(int prog_fd, int is_ret, const char *ev_name,
                         const char *sym, int *pe_fds, int max_cpus)
{
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "-:%s\n", ev_name);
    write_kprobe_event(cmd);

    snprintf(cmd, sizeof(cmd), "%c:kprobes/%s %s\n", is_ret ? 'r' : 'p', ev_name, sym);
    if (write_kprobe_event(cmd) < 0) {
        fprintf(stderr, "write_kprobe_event(%s) failed: %s\n", cmd, strerror(errno));
        return -1;
    }

    int id = read_kprobe_id(ev_name);
    if (id < 0) {
        fprintf(stderr, "read_kprobe_id(%s) failed: %s\n", ev_name, strerror(errno));
        return -1;
    }

    int ncpus = (int)sysconf(_SC_NPROCESSORS_CONF);
    if (ncpus <= 0) ncpus = 1;
    if (ncpus > max_cpus) ncpus = max_cpus;

    int attached = 0;
    for (int cpu = 0; cpu < ncpus; cpu++) {
        struct my_perf_event_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.type   = PERF_TYPE_TRACEPOINT;
        attr.size   = sizeof(attr);
        attr.config = (uint64_t)id;

        int pe = sys_perf_event_open(&attr, -1, cpu, -1, 0);
        if (pe < 0) {
            pe_fds[cpu] = -1;
            continue;
        }
        if (ioctl(pe, PERF_EVENT_IOC_SET_BPF, prog_fd) < 0) {
            if (errno != EEXIST)
                fprintf(stderr, "ioctl SET_BPF cpu %d failed: %s\n", cpu, strerror(errno));
            close(pe);
            pe_fds[cpu] = -1;
            continue;
        }
        if (ioctl(pe, PERF_EVENT_IOC_ENABLE, 0) < 0) {
            fprintf(stderr, "ioctl ENABLE cpu %d failed: %s\n", cpu, strerror(errno));
            close(pe);
            pe_fds[cpu] = -1;
            continue;
        }
        pe_fds[cpu] = pe;
        attached++;
    }
    return (attached > 0) ? 0 : -1;
}

static int load_prog(const struct my_bpf_insn *insns, uint32_t cnt, uint32_t kver)
{
    static char log_buf[65536];
    union my_bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.prog_load.prog_type    = BPF_PROG_TYPE_KPROBE;
    attr.prog_load.insn_cnt     = cnt;
    attr.prog_load.insns        = (uint64_t)(uintptr_t)insns;
    attr.prog_load.license      = (uint64_t)(uintptr_t)"GPL";
    attr.prog_load.log_level    = 1;
    attr.prog_load.log_size     = sizeof(log_buf);
    attr.prog_load.log_buf      = (uint64_t)(uintptr_t)log_buf;
    attr.prog_load.kern_version = kver;

    int fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0 && errno == EINVAL && kver != 0) {
        attr.prog_load.kern_version = 0;
        fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    }
    if (fd < 0)
        fprintf(stderr, "BPF_PROG_LOAD failed: %s\n%s\n", strerror(errno), log_buf);
    return fd;
}

static int open_listen_socket(void)
{
    int fd = -1;
    const char *env = getenv("ANDROID_SOCKET_pcscfd");
    if (env && env[0]) {
        fd = atoi(env);
        if (fd >= 0) {
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            fcntl(fd, F_SETFD, FD_CLOEXEC);
            if (listen(fd, 8) < 0) {
                perror("listen(ANDROID_SOCKET_pcscfd)");
                return -1;
            }
            return fd;
        }
    }

    const char *sock_path = "/dev/socket/pcscfd";
    unlink(sock_path);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind(/dev/socket/pcscfd)");
        close(fd);
        return -1;
    }
    chmod(sock_path, 0666);
    if (listen(fd, 8) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

static void send_reply_and_close(struct waiter *w, const char *status, const char *pcscf)
{
    char resp[320];
    int n = (pcscf && pcscf[0])
            ? snprintf(resp, sizeof(resp), "%s %s\n", status, pcscf)
            : snprintf(resp, sizeof(resp), "%s\n", status);
    if (n > 0) {
        if (n >= (int)sizeof(resp)) n = (int)sizeof(resp) - 1;
        (void)write(w->fd, resp, (size_t)n);
    }
    close(w->fd);
    w->fd = -1;
    w->parsed = 0;
    w->len = 0;
}

static void append_str(char *dst, size_t cap, const char *item)
{
    if (!item || !item[0]) return;
    size_t cur = strlen(dst);
    size_t add = strlen(item);
    if (cur == 0) {
        if (add < cap) memcpy(dst, item, add + 1);
    } else if (cur + 1 + add < cap) {
        dst[cur] = ' ';
        memcpy(dst + cur + 1, item, add + 1);
    }
}

static void handle_qmi_event(const struct qmi_event *ev)
{
    if (ev->kind == 3) {
        g_fresh = 0;
        if (g_verbose)
            fprintf(stderr, "pcscfd: TX_0027 pid=%u client=%u -> fresh=0\n",
                    ev->pid, ev->client);
        return;
    }
    if (ev->kind != 0 || ev->len < 13 || ev->len > MAX_QMI_LEN)
        return;

    const uint8_t *p = ev->data;
    uint16_t tlv_len = (uint16_t)p[11] | ((uint16_t)p[12] << 8);
    uint32_t end     = 13u + tlv_len;
    if (end > ev->len) end = ev->len;

    char pcscf[256] = {0};

    for (uint32_t off = 13; off + 3 <= end; ) {
        uint8_t  t = p[off];
        uint16_t l = (uint16_t)p[off + 1] | ((uint16_t)p[off + 2] << 8);
        off += 3;
        if (off + l > end) break;
        const uint8_t *v = &p[off];

        if (t == 0x2e && l >= 1) {
            uint8_t cnt = v[0];
            for (uint8_t i = 0; i < cnt && (size_t)(1 + (i + 1) * 16) <= l; i++) {
                char s6[INET6_ADDRSTRLEN];
                if (inet_ntop(AF_INET6, &v[1 + i * 16], s6, sizeof(s6)))
                    append_str(pcscf, sizeof(pcscf), s6);
            }
        } else if (t == 0x2d && l >= 1) {
            uint8_t cnt = v[0];
            for (uint8_t i = 0; i < cnt && (size_t)(1 + (i + 1) * 4) <= l; i++) {
                const uint8_t *a = &v[1 + i * 4];
                uint8_t be[4] = { a[3], a[2], a[1], a[0] };
                char s4[INET_ADDRSTRLEN];
                if (inet_ntop(AF_INET, be, s4, sizeof(s4)))
                    append_str(pcscf, sizeof(pcscf), s4);
            }
        } else if (t == 0x24 && l >= 1) {
            uint8_t cnt = v[0];
            uint32_t pos = 1;
            for (uint8_t i = 0; i < cnt && pos < l; i++) {
                uint8_t flen = v[pos++];
                if (pos + flen > l) break;
                char fqdn[128];
                size_t cpy = flen < sizeof(fqdn) - 1 ? flen : sizeof(fqdn) - 1;
                memcpy(fqdn, &v[pos], cpy);
                fqdn[cpy] = '\0';
                append_str(pcscf, sizeof(pcscf), fqdn);
                pos += flen;
            }
        }
        off += l;
    }

    if (pcscf[0] == '\0')
        return;

    snprintf(g_last_pcscf, sizeof(g_last_pcscf), "%s", pcscf);
    g_fresh = 1;

    if (g_verbose)
        fprintf(stderr, "pcscfd: fresh pcscf=[%s]\n", g_last_pcscf);

    for (int i = 0; i < MAX_WAITERS; i++) {
        if (g_waiters[i].fd >= 0 && g_waiters[i].parsed)
            send_reply_and_close(&g_waiters[i], "OK", g_last_pcscf);
    }
}

static void handle_waiter_read(struct waiter *w, uint64_t now)
{
    ssize_t n = read(w->fd, w->buf + w->len, sizeof(w->buf) - 1 - (size_t)w->len);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
        close(w->fd);
        w->fd = -1;
        return;
    }
    if (n < 0) return;

    w->len += (int)n;
    w->buf[w->len] = '\0';

    char *nl = strchr(w->buf, '\n');
    if (!nl && w->len < (int)sizeof(w->buf) - 1)
        return;
    if (nl) *nl = '\0';

    if (strncmp(w->buf, "GET", 3) != 0) {
        send_reply_and_close(w, "ERR", NULL);
        return;
    }

    int timeout_ms = 300;
    sscanf(w->buf + 3, "%d", &timeout_ms);
    if (timeout_ms < 0) timeout_ms = 0;
    if (timeout_ms > 2000) timeout_ms = 2000;

    if (g_fresh && g_last_pcscf[0]) {
        send_reply_and_close(w, "OK", g_last_pcscf);
        return;
    }
    if (timeout_ms == 0) {
        send_reply_and_close(w, "MISS", NULL);
        return;
    }

    w->parsed = 1;
    w->deadline_ms = now + (uint64_t)timeout_ms;
}

int main(int argc, char **argv)
{
    const char *obj_path = "/vendor/etc/bpf_progs/bpf_pcscf.o";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) g_verbose = 1;
        else obj_path = argv[i];
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rl);

    size_t obj_sz = 0;
    uint8_t *obj = read_file(obj_path, &obj_sz);
    if (!obj) {
        fprintf(stderr, "Cannot read %s: %s\n", obj_path, strerror(errno));
        return 1;
    }

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)obj;
    if (obj_sz < sizeof(Elf64_Ehdr) || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != 247) {
        fprintf(stderr, "Invalid EM_BPF ELF object\n");
        return 1;
    }

    const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(obj + eh->e_shoff);
    const char *shstr = (const char *)(obj + shdrs[eh->e_shstrndx].sh_offset);

    int maps_shndx = -1, symtab_shndx = -1;
    int kp_shndx = -1, krp_shndx = -1, wr_shndx = -1;
    for (int i = 0; i < eh->e_shnum; i++) {
        const char *name = shstr + shdrs[i].sh_name;
        if (strcmp(name, "maps") == 0)                         maps_shndx = i;
        else if (shdrs[i].sh_type == SHT_SYMTAB)               symtab_shndx = i;
        else if (strcmp(name, "kprobe/smd_pkt_read") == 0)     kp_shndx = i;
        else if (strcmp(name, "kretprobe/smd_pkt_read") == 0)  krp_shndx = i;
        else if (strcmp(name, "kprobe/smd_pkt_write") == 0)    wr_shndx = i;
    }
    if (maps_shndx < 0 || symtab_shndx < 0 || kp_shndx < 0 || krp_shndx < 0 || wr_shndx < 0) {
        fprintf(stderr, "Missing ELF sections\n");
        return 1;
    }

    const Elf64_Sym *syms = (const Elf64_Sym *)(obj + shdrs[symtab_shndx].sh_offset);
    int nsyms = (int)(shdrs[symtab_shndx].sh_size / sizeof(Elf64_Sym));
    const char *strtab = (const char *)(obj + shdrs[shdrs[symtab_shndx].sh_link].sh_offset);

    struct map_entry maps[16];
    int nmaps = 0, rb_fd = -1;
    uint32_t rb_size = 0;

    for (int i = 0; i < nsyms && nmaps < 16; i++) {
        if (syms[i].st_shndx != maps_shndx || ELF64_ST_TYPE(syms[i].st_info) == STT_SECTION)
            continue;
        uint32_t off = (uint32_t)syms[i].st_value;
        if (off + sizeof(struct my_bpf_map_def) > shdrs[maps_shndx].sh_size)
            continue;
        const struct my_bpf_map_def *md =
            (const struct my_bpf_map_def *)(obj + shdrs[maps_shndx].sh_offset + off);

        union my_bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.map_create.map_type    = md->type;
        attr.map_create.key_size    = md->key_size;
        attr.map_create.value_size  = md->value_size;
        attr.map_create.max_entries = md->max_entries;
        attr.map_create.map_flags   = md->map_flags;

        int fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
        if (fd < 0) {
            fprintf(stderr, "BPF_MAP_CREATE(%s) failed: %s\n",
                    strtab + syms[i].st_name, strerror(errno));
            return 1;
        }
        maps[nmaps].offset = off;
        maps[nmaps].fd     = fd;
        if (md->type == BPF_MAP_TYPE_RINGBUF) {
            rb_fd   = fd;
            rb_size = md->max_entries;
        }
        nmaps++;
    }
    if (rb_fd < 0 || rb_size == 0) return 1;

    for (int i = 0; i < eh->e_shnum; i++) {
        if (shdrs[i].sh_type != SHT_REL) continue;
        int target = (int)shdrs[i].sh_info;
        if (target != kp_shndx && target != krp_shndx && target != wr_shndx) continue;

        struct my_bpf_insn *insns = (struct my_bpf_insn *)(obj + shdrs[target].sh_offset);
        const Elf64_Rel *rels = (const Elf64_Rel *)(obj + shdrs[i].sh_offset);
        int nrels = (int)(shdrs[i].sh_size / sizeof(Elf64_Rel));

        for (int r = 0; r < nrels; r++) {
            uint32_t sym_idx  = (uint32_t)ELF64_R_SYM(rels[r].r_info);
            uint32_t insn_idx = (uint32_t)(rels[r].r_offset / sizeof(struct my_bpf_insn));
            if ((int)sym_idx >= nsyms) continue;

            uint32_t map_off = (ELF64_ST_TYPE(syms[sym_idx].st_info) == STT_SECTION)
                               ? (uint32_t)insns[insn_idx].imm
                               : (uint32_t)syms[sym_idx].st_value;
            for (int m = 0; m < nmaps; m++) {
                if (maps[m].offset == map_off) {
                    insns[insn_idx].src_reg = BPF_PSEUDO_MAP_FD;
                    insns[insn_idx].imm     = maps[m].fd;
                    break;
                }
            }
        }
    }

    uint32_t kver = get_kernel_version();
    int kp_fd  = load_prog((const struct my_bpf_insn *)(obj + shdrs[kp_shndx].sh_offset),
                           (uint32_t)(shdrs[kp_shndx].sh_size / sizeof(struct my_bpf_insn)), kver);
    int krp_fd = load_prog((const struct my_bpf_insn *)(obj + shdrs[krp_shndx].sh_offset),
                           (uint32_t)(shdrs[krp_shndx].sh_size / sizeof(struct my_bpf_insn)), kver);
    int wr_fd  = load_prog((const struct my_bpf_insn *)(obj + shdrs[wr_shndx].sh_offset),
                           (uint32_t)(shdrs[wr_shndx].sh_size / sizeof(struct my_bpf_insn)), kver);
    if (kp_fd < 0 || krp_fd < 0 || wr_fd < 0) return 1;

    detect_tracefs();
    int pe_in[16], pe_out[16], pe_wr[16];
    for (int i = 0; i < 16; i++) { pe_in[i] = -1; pe_out[i] = -1; pe_wr[i] = -1; }

    if (attach_kprobe(kp_fd,  0, "qmi_smd_in",  "smd_pkt_read",  pe_in,  16) < 0 ||
        attach_kprobe(krp_fd, 1, "qmi_smd_out", "smd_pkt_read",  pe_out, 16) < 0 ||
        attach_kprobe(wr_fd,  0, "qmi_smd_wr",  "smd_pkt_write", pe_wr,  16) < 0)
        return 1;

    long page_size = sysconf(_SC_PAGESIZE);
    void *cons_page = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE, MAP_SHARED, rb_fd, 0);
    void *prod_page = mmap(NULL, (size_t)page_size + 2u * rb_size, PROT_READ, MAP_SHARED, rb_fd, page_size);
    if (cons_page == MAP_FAILED || prod_page == MAP_FAILED) {
        perror("mmap(ringbuf)");
        return 1;
    }

    int listen_fd = open_listen_socket();
    if (listen_fd < 0) return 1;

    for (int i = 0; i < MAX_WAITERS; i++) g_waiters[i].fd = -1;

    volatile unsigned long *cons_ptr = (volatile unsigned long *)cons_page;
    volatile unsigned long *prod_ptr = (volatile unsigned long *)prod_page;
    const uint8_t *rb_data = (const uint8_t *)prod_page + page_size;
    unsigned long mask = rb_size - 1;
    unsigned long cons = __atomic_load_n(cons_ptr, __ATOMIC_ACQUIRE);

    fprintf(stderr, "pcscfd ready\n");

    while (!g_stop) {
        struct pollfd pfds[2 + MAX_WAITERS];
        int widx[MAX_WAITERS];
        int nfds = 0;

        pfds[nfds].fd = rb_fd;     pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        pfds[nfds].fd = listen_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;

        uint64_t now = now_ms();
        int poll_ms = 500;

        for (int i = 0; i < MAX_WAITERS; i++) {
            if (g_waiters[i].fd < 0) continue;
            if (now >= g_waiters[i].deadline_ms) {
                send_reply_and_close(&g_waiters[i], g_waiters[i].parsed ? "TIMEOUT" : "ERR", NULL);
                continue;
            }
            int rem = (int)(g_waiters[i].deadline_ms - now);
            if (rem < poll_ms) poll_ms = rem;
            if (!g_waiters[i].parsed) {
                widx[nfds] = i;
                pfds[nfds].fd = g_waiters[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        int pr = poll(pfds, (nfds_t)nfds, poll_ms);
        if (pr < 0 && errno == EINTR) continue;

        unsigned long prod = __atomic_load_n(prod_ptr, __ATOMIC_ACQUIRE);
        while (cons < prod) {
            const uint32_t *hdr = (const uint32_t *)(rb_data + (cons & mask));
            uint32_t len = __atomic_load_n(&hdr[0], __ATOMIC_ACQUIRE);
            if (len & RB_BUSY_BIT) break;

            uint32_t rec_sz = ((len & 0x0FFFFFFFu) + RB_HDR_SZ + 7u) & ~7u;
            if (!(len & RB_DISCARD_BIT) && (len & 0x0FFFFFFFu) >= sizeof(struct qmi_event)) {
                const struct qmi_event *ev =
                    (const struct qmi_event *)(rb_data + ((cons + RB_HDR_SZ) & mask));
                handle_qmi_event(ev);
            }
            cons += rec_sz;
            __atomic_store_n(cons_ptr, cons, __ATOMIC_RELEASE);
        }

        now = now_ms();
        if (pfds[1].revents & POLLIN) {
            for (;;) {
                int cfd = accept(listen_fd, NULL, NULL);
                if (cfd < 0) break;
                int fl = fcntl(cfd, F_GETFL, 0);
                if (fl >= 0) fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
                fcntl(cfd, F_SETFD, FD_CLOEXEC);

                int placed = 0;
                for (int i = 0; i < MAX_WAITERS; i++) {
                    if (g_waiters[i].fd < 0) {
                        g_waiters[i].fd = cfd;
                        g_waiters[i].parsed = 0;
                        g_waiters[i].len = 0;
                        g_waiters[i].deadline_ms = now + 500;
                        placed = 1;
                        break;
                    }
                }
                if (!placed) close(cfd);
            }
        }

        for (int p = 2; p < nfds; p++) {
            if (pfds[p].revents & (POLLIN | POLLHUP | POLLERR)) {
                struct waiter *w = &g_waiters[widx[p]];
                if (w->fd >= 0 && !w->parsed)
                    handle_waiter_read(w, now);
            }
        }
    }

    close(listen_fd);
    for (int i = 0; i < MAX_WAITERS; i++)
        if (g_waiters[i].fd >= 0) close(g_waiters[i].fd);
    for (int i = 0; i < 16; i++) {
        if (pe_in[i]  >= 0) close(pe_in[i]);
        if (pe_out[i] >= 0) close(pe_out[i]);
        if (pe_wr[i]  >= 0) close(pe_wr[i]);
    }
    write_kprobe_event("-:qmi_smd_in\n");
    write_kprobe_event("-:qmi_smd_out\n");
    write_kprobe_event("-:qmi_smd_wr\n");
    free(obj);
    return 0;
}
