/* bpf_pcscf.c - patch qdp_profile (0x0027) to ask network for P-CSCF fields in PCO
+ patch RIL PCO request 0x002D bitmask to include P-CSCF to reply + intercept P-CSCF from reply


 1. The bpf probe intercepts a packet with default lte attach profile,
    steals 4 bytes from the name (by renaming qdp_profile => qdp_ims), and writes the pcscf_from_pco flag (0x1f) to these bytes.

 2. After this, bpf intercepts the GET_RUNTIME_SETTINGS requests from RIL and enables the bit to request the pcscf fields from modem.

 3. Then it intercepts the response packet and extracts the pcscf fields from it.

 4. After it obtained P-CSCFs send to userspace daemon using bpf_ringbuf map.

 Idea: acroreiser
 Assisted-by: Gemini 4 Hydrogen

 Part of hammerhead (Nexus 5) device tree,
 2026, December, 6
*/
#define SEC(name) __attribute__((section(name), used))
#define MAX_QMI_LEN 512

struct arm32_regs {
    u32 uregs[18];
};

struct qmi_event {
    u32 pid;
    u32 len;
    u8  client;
    u8  kind;   /* 0 = RX 0x002D, 1 = TX 0x002D patched, 3 = TX 0x0027 patched */
    u8  pad[6];
    u64 data[64];
};

struct bpf_map_def SEC("maps") read_args = {
    .type        = BPF_MAP_TYPE_HASH,
    .key_size    = sizeof(u64),
    .value_size  = sizeof(u64),
    .max_entries = 1024,
    .map_flags   = 0,
};

struct bpf_map_def SEC("maps") rb = {
    .type        = BPF_MAP_TYPE_RINGBUF,
    .key_size    = 0,
    .value_size  = 0,
    .max_entries = 64 * 1024,
    .map_flags   = 0,
};

SEC("kprobe/smd_pkt_write")
int kp_smd_pkt_write(struct arm32_regs *ctx)
{
    u64 user_buf = (u64)ctx->uregs[1];
    u32 count    = (u32)ctx->uregs[2];
    if (count < 20)
        return 0;

    u8 hdr[13];
    if (bpf_probe_read(hdr, 13, (const void *)user_buf) < 0)
        return 0;

    if (hdr[0] != 0x01 || hdr[4] != 0x01 || hdr[6] != 0x00)
        return 0;

    u16 msg_id = (u16)hdr[9] | ((u16)hdr[10] << 8);

    if (msg_id == 0x0027 && count == 45) {
        u8 p[28];
        if (bpf_probe_read(p, 28, (const void *)(user_buf + 13)) < 0)
            return 0;

        /* 3GPP (01 01 00 00) + name "qdp..." (10 0b 00 qdp) + apn "ims" (14 03 00 ims) */
        if (p[0]  != 0x01 || p[1]  != 0x01 || p[2]  != 0x00 || p[3]  != 0x00) return 0;
        if (p[4]  != 0x10 || p[5]  != 0x0b || p[6]  != 0x00)                 return 0;
        if (p[7]  != 'q'  || p[8]  != 'd'  || p[9]  != 'p')                  return 0;
        if (p[22] != 0x14 || p[23] != 0x03 || p[24] != 0x00)                 return 0;
        if (p[25] != 'i'  || p[26] != 'm'  || p[27] != 's')                  return 0;

        u8 patch[14] = {
            0x10, 0x07, 0x00, 'q', 'd', 'p', '_', 'i', 'm', 's',
            0x1f, 0x01, 0x00, 0x01
        };
        s32 wr = (s32)bpf_probe_write_user((void *)(user_buf + 17), patch, 14);

        struct qmi_event *evt = bpf_ringbuf_reserve(&rb, sizeof(struct qmi_event), 0);
        if (!evt)
            return 0;

        u64 id = bpf_get_current_pid_tgid();
        evt->pid    = (u32)(id >> 32);
        evt->len    = (u32)wr;
        evt->client = hdr[5];
        evt->kind   = 3;
        bpf_ringbuf_submit(evt, 0);
        return 0;
    }

    if (msg_id == 0x002D) {
        u8 tlv[7];
        if (bpf_probe_read(tlv, 7, (const void *)(user_buf + 13)) < 0)
            return 0;
        if (tlv[0] != 0x10 || tlv[1] != 0x04 || tlv[2] != 0x00)
            return 0;

        u32 old_mask = (u32)tlv[3] | ((u32)tlv[4] << 8) |
                       ((u32)tlv[5] << 16) | ((u32)tlv[6] << 24);
        u32 new_mask = old_mask | 0x1C00;

        s32 wr = 0;
        if (new_mask != old_mask)
            wr = (s32)bpf_probe_write_user((void *)(user_buf + 16), &new_mask, 4);

        struct qmi_event *evt = bpf_ringbuf_reserve(&rb, sizeof(struct qmi_event), 0);
        if (!evt)
            return 0;

        u64 id = bpf_get_current_pid_tgid();
        evt->pid     = (u32)(id >> 32);
        evt->len     = (u32)wr;
        evt->client  = hdr[5];
        evt->kind    = 1;
        evt->data[0] = (u64)old_mask | ((u64)new_mask << 32);
        bpf_ringbuf_submit(evt, 0);
    }
    return 0;
}

SEC("kprobe/smd_pkt_read")
int kp_smd_pkt_read(struct arm32_regs *ctx)
{
    u64 id  = bpf_get_current_pid_tgid();
    u64 buf = (u64)ctx->uregs[1];
    bpf_map_update_elem(&read_args, &id, &buf, BPF_ANY);
    return 0;
}

#define RD_CHUNK(IDX4, OFF) \
    if ((OFF) < copy_len) { \
        if (bpf_probe_read(tmp, 32, (const void *)(user_buf + (OFF))) == 0) { \
            evt->data[(IDX4) + 0] = tmp[0]; \
            evt->data[(IDX4) + 1] = tmp[1]; \
            evt->data[(IDX4) + 2] = tmp[2]; \
            evt->data[(IDX4) + 3] = tmp[3]; \
        } \
    }

SEC("kretprobe/smd_pkt_read")
int krp_smd_pkt_read(struct arm32_regs *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u64 *bufp = bpf_map_lookup_elem(&read_args, &id);
    if (!bufp)
        return 0;

    u64 user_buf = *bufp;
    bpf_map_delete_elem(&read_args, &id);

    s32 ret = (s32)ctx->uregs[0];
    if (ret < 13)
        return 0;

    u8 hdr[13];
    if (bpf_probe_read(hdr, 13, (const void *)user_buf) < 0)
        return 0;

    if (hdr[0] != 0x01 || hdr[4] != 0x01)
        return 0;
    if (hdr[6] != 0x02 && hdr[6] != 0x04)
        return 0;

    u16 msg_id = (u16)hdr[9] | ((u16)hdr[10] << 8);
    if (msg_id != 0x002D)
        return 0;

    u32 copy_len = (u32)ret;
    if (copy_len > MAX_QMI_LEN)
        copy_len = MAX_QMI_LEN;

    struct qmi_event *evt = bpf_ringbuf_reserve(&rb, sizeof(struct qmi_event), 0);
    if (!evt)
        return 0;

    evt->pid    = (u32)(id >> 32);
    evt->len    = copy_len;
    evt->client = hdr[5];
    evt->kind   = 0;

    u64 tmp[4];
    RD_CHUNK(0,  0);   RD_CHUNK(4,  32);  RD_CHUNK(8,  64);  RD_CHUNK(12, 96);
    RD_CHUNK(16, 128); RD_CHUNK(20, 160); RD_CHUNK(24, 192); RD_CHUNK(28, 224);
    RD_CHUNK(32, 256); RD_CHUNK(36, 288); RD_CHUNK(40, 320); RD_CHUNK(44, 352);
    RD_CHUNK(48, 384); RD_CHUNK(52, 416); RD_CHUNK(56, 448); RD_CHUNK(60, 480);

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";