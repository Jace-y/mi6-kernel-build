#!/usr/bin/env python3
"""KSU-Next legacy manual syscall hooks for pre-GKI kernels (4.4/4.9/4.14/4.19).

Signatures follow the official KernelSU-Next non-GKI integration guide:
  https://kernelsu-next.github.io/webpage/zh_CN/pages/how-to-integrate-for-non-gki.html

All hooks are wrapped in CONFIG_KSU and guarded by a per-file "call marker" so the
script is fully idempotent: re-running on an already patched tree is a no-op.
Must be executed from the kernel source root (cwd == $KERNEL_DIR).
"""
import os, sys

TAG = "__KSU_NEXT_HOOK__"  # trailing comment marker on every injected hook call

def read(p):
    with open(p, encoding="utf-8", errors="surrogateescape") as f:
        return f.readlines()

def write(p, lines):
    with open(p, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.writelines(lines)

def insert_before(lines, anchor, block):
    for i, l in enumerate(lines):
        if anchor in l:
            lines[i:i] = [x + "\n" for x in block]
            return True
    raise RuntimeError("anchor not found: %r" % anchor)

def insert_after(lines, anchor, block, after_occurrence=1):
    seen = 0
    for i, l in enumerate(lines):
        if anchor in l:
            seen += 1
            if seen == after_occurrence:
                lines[i+1:i+1] = [x + "\n" for x in block]
                return True
    raise RuntimeError("anchor #%d not found: %r" % (after_occurrence, anchor))

def already(lines):
    return any(TAG in x for x in lines)

def patch(path, fn):
    if not os.path.isfile(path):
        print("[!] %s not found, skipping" % path)
        return
    lines = read(path)
    if already(lines):
        print("[=] %s already patched" % path)
        return
    fn(lines)
    write(path, lines)
    print("[+] %s patched" % path)

def tagged(s):
    return s + " /* %s */" % TAG

# ---- fs/exec.c : hook do_execveat_common (covers do_execve/do_execveat/compat) ----
def do_exec(lines):
    insert_before(lines, "static int do_execveat_common(int fd", [
        "#ifdef CONFIG_KSU",
        "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,",
        "\t\t\t\tvoid *argv, void *envp, int *flags);",
        "#endif",
    ])
    for i, l in enumerate(lines):
        if "static int do_execveat_common(int fd" in l:
            for j in range(i, min(i+8, len(lines))):
                if "{" in lines[j]:
                    lines[j+1:j+1] = [tagged("\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);") + "\n"]
                    return
            raise RuntimeError("do_execveat_common opening brace not found")
    raise RuntimeError("do_execveat_common not found")

# ---- fs/open.c : hook do_faccessat (all faccessat callers funnel here) ----
def do_open(lines):
    insert_before(lines, "long do_faccessat(int dfd", [
        "#ifdef CONFIG_KSU",
        "extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,",
        "\t\t\t\tint *mode, int *flags);",
        "#endif",
    ])
    insert_before(lines, "if (mode & ~S_IRWXO)", [
        tagged("\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);"),
    ])

# ---- fs/read_write.c : hook vfs_read (KSU-Next legacy keeps this dummy) ----
def do_rw(lines):
    insert_before(lines, "ssize_t vfs_read(struct file", [
        "#ifdef CONFIG_KSU",
        "extern bool ksu_vfs_read_hook __read_mostly;",
        "extern int ksu_handle_vfs_read(struct file **file_ptr, char __user **buf_ptr,",
        "\t\tsize_t *count_ptr, loff_t **pos);",
        "#endif",
    ])
    in_fn = False
    for i, l in enumerate(lines):
        if "ssize_t vfs_read(struct file" in l:
            in_fn = True
        if in_fn and "ssize_t ret;" in l:
            lines[i+1:i+1] = [
                tagged("\tif (unlikely(ksu_vfs_read_hook))") + "\n",
                "\t\tksu_handle_vfs_read(&file, &buf, &count, &pos);\n",
            ]
            return
    raise RuntimeError("vfs_read 'ssize_t ret;' anchor not found")

# ---- fs/stat.c : hook the plain newfstatat before vfs_fstatat ----
def do_stat(lines):
    insert_before(lines, "SYSCALL_DEFINE4(newfstatat, int, dfd", [
        "#ifdef CONFIG_KSU",
        "extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);",
        "#endif",
    ])
    in_fn = False
    for i, l in enumerate(lines):
        if "SYSCALL_DEFINE4(newfstatat, int, dfd" in l:
            in_fn = True
        if in_fn and "vfs_fstatat(dfd, filename, &stat, flag)" in l:
            lines[i:i] = [tagged("\tksu_handle_stat(&dfd, &filename, &flag);") + "\n"]
            return
    raise RuntimeError("newfstatat vfs_fstatat anchor not found")

# ---- kernel/reboot.c : hook sys_reboot (KSU-Next MANDATORY sentinel) ----
def do_reboot(lines):
    insert_before(lines, "SYSCALL_DEFINE4(reboot, int, magic1", [
        "#ifdef CONFIG_KSU",
        "extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg);",
        "#endif",
    ])
    # place AFTER all local declarations (int ret = 0;) to stay C89-clean
    insert_after(lines, "\tint ret = 0;", [
        tagged("\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);"),
    ])

# ---- drivers/input/input.c : safety mode hook ----
def do_input(lines):
    insert_before(lines, "static void input_handle_event", [
        "#ifdef CONFIG_KSU",
        "extern bool ksu_input_hook __read_mostly;",
        "extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);",
        "#endif",
    ])
    insert_after(lines, "int disposition = input_get_disposition(dev, type, code, &value);", [
        tagged("\tif (unlikely(ksu_input_hook))"),
        "\t\tksu_handle_input_handle_event(&type, &code, &value);",
    ])

patch("fs/exec.c", do_exec)
patch("fs/open.c", do_open)
patch("fs/read_write.c", do_rw)
patch("fs/stat.c", do_stat)
patch("kernel/reboot.c", do_reboot)
patch("drivers/input/input.c", do_input)

# ---- vendor fix: stub out msm_sensor_match_vcm_id (CONFIG_MACH_MI vendor code
#      references vcm_id_info which is absent from this trimmed source tree) ----
def do_vcm_stub(lines):
    if any("vendor vcm_id_info struct absent" in x for x in lines):
        return  # already stubbed
    start = None
    for i, l in enumerate(lines):
        if l.strip() == "#ifdef CONFIG_MACH_MI" and i + 1 < len(lines) \
           and lines[i+1].lstrip().startswith("int msm_sensor_match_vcm_id("):
            start = i
            break
    if start is None:
        print("[=] msmsensor vcm stub: anchor not found, skipping")
        return
    func_start = start + 1
    end = None
    for j in range(func_start, len(lines)):
        if lines[j].rstrip("\n") == "}":
            for k in range(j+1, min(j+4, len(lines))):
                if lines[k].strip() == "#endif":
                    end = k
                    break
            break
    if end is None:
        raise RuntimeError("vcm function end not found")
    new = [
        "#ifdef CONFIG_MACH_MI\n",
        "int msm_sensor_match_vcm_id(struct msm_sensor_ctrl_t *s_ctrl)\n",
        "{\n",
        "\t/* stub: vendor vcm_id_info struct absent in trimmed source */\n",
        "\treturn 0;\n",
        "}\n",
        "#endif\n",
    ]
    lines[start:end+1] = new

patch("drivers/media/platform/msm/camera_v2/sensor/msm_sensor.c", do_vcm_stub)
print("[*] KSU-Next manual hooks + vendor vcm stub done")
