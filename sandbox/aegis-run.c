/* aegis-run: rootless sandbox supervisor for AI-agent shell commands.
 *
 * Landlock limits which files can be reached. A seccomp user-notification filter
 * sends every open/socket/connect/send/exec to this supervisor, which
 *   - opens files itself and injects the descriptor, so the object that was checked
 *     is the object the program gets (no check-then-swap race on file opens);
 *   - serves a redacted in-memory copy for files with protected blocks;
 *   - flips the session to TAINTED when confidential data is opened, and cuts all
 *     internet sockets BEFORE the program receives the confidential descriptor;
 *   - stamps files written by a tainted session (user.aegis.tainted), so copies stay tracked.
 * Anything unexpected fails closed. See docs/THREAT_MODEL.md for what is not covered.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef __x86_64__
#error "aegis-run supports x86_64 only"
#endif
#define X_TAINT "user.aegis.tainted"
#define X_LEVEL "user.aegis.level"
#define FS_IOCTL_DEV (1ULL << 15) /* newer than some distro headers */
#define SCOPE_ABSTRACT_UNIX (1ULL << 0)
#define SCOPE_SIGNAL (1ULL << 1)
#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif

struct ruleset { uint64_t fs, net, scoped; };
enum kind { K_NONE, K_CONF, K_DENY, K_VIEW };
struct rule { enum kind kind; char *path; dev_t dev; ino_t ino; char *data; size_t len; };

static struct rule *rules; static int nrules;
static const char *ro[64], *rw[8]; static int nro, nrw, ports[32], nports;
static int evfd = -1, lfd = -1, tainted, net_off, timeout_s = 60;
static pid_t me, child;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static struct { int fd; dev_t dev; ino_t ino; } *wr; static int nwr, capwr;
static struct { int fd; ino_t ino; int missed; } socks[1024]; static int nsocks;
static uint64_t n_notif, ns_total;

static void die(const char *m) { fprintf(stderr, "aegis-run: %s: %s\n", m, strerror(errno)); _exit(125); }
static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }

/* ---- events: one JSON object per line ---- */
static void event(const char *type, pid_t pid, const char *detail) {
	if (evfd < 0) return;
	char out[9000], comm[64] = "", p[64]; size_t n;
	snprintf(p, sizeof p, "/proc/%d/comm", pid);
	int c = open(p, O_RDONLY | O_CLOEXEC);
	if (c >= 0) { ssize_t r = read(c, comm, sizeof comm - 1); if (r > 0) comm[r - 1] = 0; close(c); }
	n = snprintf(out, sizeof out, "{\"type\":\"%s\",\"pid\":%d,\"comm\":\"", type, pid);
	for (int pass = 0; pass < 2; pass++) {
		for (const unsigned char *s = (const unsigned char *)(pass ? detail : comm); *s && n < sizeof out - 32; s++) {
			if (*s == '"' || *s == '\\') { out[n++] = '\\'; out[n++] = *s; }
			else if (*s < 0x20 || *s >= 0x7f) n += snprintf(out + n, 7, "\\u%04x", *s);
			else out[n++] = *s;
		}
		n += snprintf(out + n, 20, pass ? "\"}\n" : "\",\"detail\":\"");
	}
	if (write(evfd, out, n) < 0) {}
}
static void eventf(const char *type, pid_t pid, const char *fmt, ...) {
	char b[4500]; va_list a; va_start(a, fmt); vsnprintf(b, sizeof b, fmt, a); va_end(a); event(type, pid, b);
}

/* ---- Landlock ---- */
static void allow(int rs, const char *path, uint64_t acc) {
	struct landlock_path_beneath_attr a = { .allowed_access = acc };
	a.parent_fd = open(path, O_PATH | O_CLOEXEC);
	if (a.parent_fd < 0) return; /* optional system path missing: stays denied */
	struct stat st; fstat(a.parent_fd, &st);
	if (!S_ISDIR(st.st_mode)) a.allowed_access &= LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE | FS_IOCTL_DEV;
	if (syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &a, 0)) die("landlock_add_rule");
	close(a.parent_fd);
}
static int abi;
static void confine_files(void) {
	uint64_t all = (1ULL << 15) - 1, rx = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
	if (abi >= 5) all |= FS_IOCTL_DEV;
	struct ruleset r = { .fs = all };
	int rs = syscall(SYS_landlock_create_ruleset, &r, sizeof r.fs, 0);
	if (rs < 0) die("landlock_create_ruleset");
	for (int i = 0; i < nro; i++) allow(rs, ro[i], rx);
	uint64_t dev = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
	allow(rs, "/dev/null", dev); allow(rs, "/dev/zero", dev);
	allow(rs, "/dev/urandom", LANDLOCK_ACCESS_FS_READ_FILE); allow(rs, "/dev/random", LANDLOCK_ACCESS_FS_READ_FILE);
	for (int i = 0; i < nrw; i++) allow(rs, rw[i], all & ~(FS_IOCTL_DEV | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK));
	if (syscall(SYS_landlock_restrict_self, rs, 0)) die("landlock_restrict_self");
	close(rs);
}
/* Second, inner layer for the command only: the kernel itself refuses native TCP connects
 * (the supervisor connects on its behalf) and signals to anything outside the sandbox. */
static void confine_child(void) {
	/* REFER must be handled and granted here: a layer that leaves it out forbids moving files between folders */
	struct ruleset r = { .fs = LANDLOCK_ACCESS_FS_REFER, .net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP };
	if (abi >= 6) r.scoped = SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL;
	int rs = syscall(SYS_landlock_create_ruleset, &r, abi >= 6 ? sizeof r : 2 * sizeof(uint64_t), 0);
	if (rs < 0) die("landlock (inner)");
	allow(rs, "/", LANDLOCK_ACCESS_FS_REFER);
	if (syscall(SYS_landlock_restrict_self, rs, 0)) die("landlock (inner)");
	close(rs);
}

/* ---- seccomp ---- */
#define LD(f) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, f))
#define RET(v) BPF_STMT(BPF_RET | BPF_K, v)
#define ON(nr, v) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1), RET(v)
#define ERR(e) (SECCOMP_RET_ERRNO | (e))
#define ASK SECCOMP_RET_USER_NOTIF
static int install_filter(void) {
	struct sock_filter f[] = {
		LD(arch), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0), RET(SECCOMP_RET_KILL_PROCESS),
		LD(nr), BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1), RET(SECCOMP_RET_KILL_PROCESS),
		ON(SYS_openat, ASK), ON(SYS_open, ASK), ON(SYS_creat, ASK), ON(SYS_execve, ASK),
		ON(SYS_socket, ASK), ON(SYS_connect, ASK), ON(SYS_sendto, ASK), ON(SYS_sendmsg, ASK), ON(SYS_sendmmsg, ASK),
		/* ways to open files or move data without the calls above; ENOSYS makes libc fall back */
		ON(SYS_openat2, ERR(ENOSYS)), ON(SYS_execveat, ERR(ENOSYS)), ON(SYS_io_uring_setup, ERR(ENOSYS)),
		ON(SYS_io_uring_enter, ERR(ENOSYS)), ON(SYS_io_uring_register, ERR(ENOSYS)),
		ON(SYS_open_by_handle_at, ERR(EPERM)), ON(SYS_ptrace, ERR(EPERM)), ON(SYS_process_vm_readv, ERR(EPERM)),
		ON(SYS_process_vm_writev, ERR(EPERM)), ON(SYS_pidfd_getfd, ERR(EPERM)), ON(SYS_kcmp, ERR(EPERM)),
		ON(SYS_unshare, ERR(EPERM)), ON(SYS_setns, ERR(EPERM)), ON(SYS_chroot, ERR(EPERM)),
		ON(SYS_mount, ERR(EPERM)), ON(SYS_open_tree, ERR(EPERM)), ON(SYS_move_mount, ERR(EPERM)), ON(SYS_fsopen, ERR(EPERM)),
		ON(SYS_bpf, ERR(EPERM)), ON(SYS_perf_event_open, ERR(EPERM)), ON(SYS_userfaultfd, ERR(EPERM)), ON(SYS_seccomp, ERR(EPERM)),
		ON(SYS_add_key, ERR(EPERM)), ON(SYS_keyctl, ERR(EPERM)), ON(SYS_request_key, ERR(EPERM)),
		ON(SYS_shmget, ERR(EPERM)), ON(SYS_msgget, ERR(EPERM)), ON(SYS_semget, ERR(EPERM)), ON(SYS_mq_open, ERR(EPERM)),
		ON(SYS_shmat, ERR(EPERM)), ON(SYS_msgsnd, ERR(EPERM)), ON(SYS_listen, ERR(EPERM)),
		/* labels may only be changed by the supervisor */
		ON(SYS_setxattr, ERR(EOPNOTSUPP)), ON(SYS_lsetxattr, ERR(EOPNOTSUPP)), ON(SYS_fsetxattr, ERR(EOPNOTSUPP)),
		ON(SYS_removexattr, ERR(EPERM)), ON(SYS_lremovexattr, ERR(EPERM)), ON(SYS_fremovexattr, ERR(EPERM)),
		ON(463 /* setxattrat */, ERR(ENOSYS)), ON(466 /* removexattrat */, ERR(ENOSYS)), ON(467 /* open_tree_attr */, ERR(ENOSYS)),
		/* unix datagram pairs could be re-addressed to host sockets */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socketpair, 0, 4),
		LD(args[1]), BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_DGRAM, 0, 1), RET(ERR(EACCES)),
		/* TCP_FASTOPEN_CONNECT delays the connection to the first write(), which is not supervised */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_setsockopt, 0, 5),
		LD(args[1]), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 3),
		LD(args[2]), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 30, 0, 1), RET(ERR(EPERM)),
		RET(SECCOMP_RET_ALLOW),
	};
	struct sock_fprog p = { sizeof f / sizeof *f, f };
	return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, &p);
}

/* ---- helpers for talking to the notified process ---- */
static int alive(uint64_t id) { return ioctl(lfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0; }
static void reply(uint64_t id, int err, uint32_t flags) {
	struct seccomp_notif_resp r = { .id = id, .error = -err, .flags = flags };
	ioctl(lfd, SECCOMP_IOCTL_NOTIF_SEND, &r);
}
static void give(uint64_t id, int fd, int cloexec) {
	struct seccomp_notif_addfd a = { .id = id, .srcfd = fd, .flags = SECCOMP_ADDFD_FLAG_SEND, .newfd_flags = cloexec ? O_CLOEXEC : 0 };
	if (ioctl(lfd, SECCOMP_IOCTL_NOTIF_ADDFD, &a) < 0 && errno != ENOENT) reply(id, errno, 0);
}
static ssize_t peek(pid_t pid, uint64_t addr, void *buf, size_t n) {
	struct iovec l = { buf, n }, r = { (void *)addr, n };
	return process_vm_readv(pid, &l, 1, &r, 1, 0);
}
static int peek_path(pid_t pid, uint64_t addr, char *out) { /* PATH_MAX buffer; never crosses a page per read */
	size_t n = 0;
	while (n < PATH_MAX) {
		size_t k = 4096 - ((addr + n) & 4095); if (k > PATH_MAX - n) k = PATH_MAX - n;
		ssize_t r = peek(pid, addr + n, out + n, k);
		if (r <= 0) return EFAULT;
		if (memchr(out + n, 0, r)) return 0;
		n += r;
	}
	return ENAMETOOLONG;
}
static int grab_fd(pid_t tid, int fd) { /* the process's own descriptor, duplicated here */
	char p[64], line[128]; int tgid = tid; snprintf(p, sizeof p, "/proc/%d/status", tid);
	FILE *f = fopen(p, "re"); if (!f) return -1;
	while (fgets(line, sizeof line, f)) if (sscanf(line, "Tgid: %d", &tgid) == 1) break;
	fclose(f);
	int pf = syscall(SYS_pidfd_open, tgid, 0); if (pf < 0) return -1;
	int r = syscall(SYS_pidfd_getfd, pf, fd, 0); int e = errno; close(pf); errno = e; return r;
}
static void fd_path(int fd, char *out, size_t n) {
	char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	ssize_t r = readlink(p, out, n - 1); out[r > 0 ? r : 0] = 0;
}

/* ---- labels: looked up on the opened object, by inode, by label, then by resolved path ---- */
static int under(const char *p, const char *root) { size_t n = strlen(root); return !strncmp(p, root, n) && (p[n] == 0 || p[n] == '/'); }
static int has_taint(int fd) { char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd); return getxattr(p, X_TAINT, NULL, 0) >= 0; }
/* Returns the strongest rule; *conf is set if reading the object must also taint the session. */
static struct rule *lookup(int fd, const char *path, int *conf) {
	static struct rule by_label = { .kind = K_DENY };
	struct stat st; struct rule *best = NULL; char p[64], lv[32]; *conf = 0;
	if (fstat(fd, &st)) return NULL;
	for (int i = 0; i < nrules; i++)
		if ((rules[i].ino == st.st_ino && rules[i].dev == st.st_dev) || under(path, rules[i].path)) {
			if (rules[i].kind == K_CONF) *conf = 1;
			if (!best || rules[i].kind > best->kind) best = &rules[i];
		}
	/* the label on the file itself counts even if the rule list missed it */
	snprintf(p, sizeof p, "/proc/self/fd/%d", fd); ssize_t n = getxattr(p, X_LEVEL, lv, sizeof lv);
	if (n > 0) { if (n == 8 && !memcmp(lv, "MASK_PDF", 8)) return &by_label; *conf = 1; }
	return best;
}
static int stamp(int fd) {
	char p[64]; struct stat st; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	if (!setxattr(p, X_TAINT, "1", 1, 0)) return 0;
	/* labels need write permission, and some programs (Git) create their files read-only */
	if (errno != EACCES || fstat(fd, &st) || chmod(p, (st.st_mode & 07777) | S_IWUSR)) return -1;
	int r = setxattr(p, X_TAINT, "1", 1, 0), e = errno; chmod(p, st.st_mode & 07777); errno = e; return r;
}

/* mu held. Order matters: network is cut and earlier outputs are stamped before the caller
 * hands over the confidential descriptor. */
static int taint_locked(pid_t pid, const char *why) {
	if (tainted) return 0;
	tainted = 1;
	for (int i = 0; i < nsocks; i++) shutdown(socks[i].fd, SHUT_RDWR);
	int bad = 0, cut = nsocks;
	for (int i = 0; i < nwr; i++) if (stamp(wr[i].fd)) bad = errno;
	eventf("TAINT_FLIP", pid, "%s (cut %d socket(s), stamped %d earlier output(s))", why, cut, nwr);
	return bad;
}
static int track_write(int fd) { /* mu held; O_PATH so executables can still be run (no ETXTBSY) */
	struct stat st; if (fstat(fd, &st)) return errno;
	for (int i = 0; i < nwr; i++) if (wr[i].ino == st.st_ino && wr[i].dev == st.st_dev) return 0;
	if (nwr == capwr) { void *n = realloc(wr, (capwr = capwr ? capwr * 2 : 256) * sizeof *wr); if (!n) return ENOMEM; wr = n; }
	char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
	int o = open(p, O_PATH | O_CLOEXEC); if (o < 0) return errno;
	wr[nwr].fd = o; wr[nwr].dev = st.st_dev; wr[nwr++].ino = st.st_ino; return 0;
}

/* ---- file opens ---- */
#define OPEN_OK (O_ACCMODE | O_APPEND | O_ASYNC | O_CLOEXEC | O_CREAT | O_DIRECT | O_DIRECTORY | O_DSYNC | O_EXCL | O_NOATIME | O_NOCTTY | O_NOFOLLOW | O_NONBLOCK | O_PATH | O_SYNC | O_TMPFILE | O_TRUNC)
static int resolve(pid_t pid, int dirfd, const char *path, int flags, mode_t mode) {
	char p[128]; int n = -1; char tail = 0;
	/* /proc/self must mean the program, not this supervisor */
	if (sscanf(path, "/proc/self/fd/%d%c", &n, &tail) == 1 || sscanf(path, "/proc/thread-self/fd/%d%c", &n, &tail) == 1 || sscanf(path, "/dev/fd/%d%c", &n, &tail) == 1) {}
	else if (!strcmp(path, "/dev/stdin")) n = 0; else if (!strcmp(path, "/dev/stdout")) n = 1; else if (!strcmp(path, "/dev/stderr")) n = 2;
	else n = -1;
	if (n >= 0) { snprintf(p, sizeof p, "/proc/%d/fd/%d", pid, n); return open(p, (flags & ~(O_CREAT | O_EXCL | O_NOFOLLOW)) | O_CLOEXEC); }
	if (!strcmp(path, "/proc/self/exe")) { snprintf(p, sizeof p, "/proc/%d/exe", pid); return open(p, (flags & ~O_NOFOLLOW) | O_CLOEXEC); }
	char buf[PATH_MAX + 32];
	if (!strncmp(path, "/proc/self", 10) && (path[10] == '/' || !path[10])) { snprintf(buf, sizeof buf, "/proc/%d%s", pid, path + 10); path = buf; }
	else if (!strncmp(path, "/proc/thread-self", 17) && (path[17] == '/' || !path[17])) { snprintf(buf, sizeof buf, "/proc/%d%s", pid, path + 17); path = buf; }
	else if (!strncmp(path, "/dev/fd", 7) && !path[7 + strspn(path + 7, "/")]) { snprintf(buf, sizeof buf, "/proc/%d/fd", pid); path = buf; }
	int base = AT_FDCWD;
	if (path[0] != '/') {
		if (dirfd == AT_FDCWD) snprintf(p, sizeof p, "/proc/%d/cwd", pid); else snprintf(p, sizeof p, "/proc/%d/fd/%d", pid, dirfd);
		if ((base = open(p, O_PATH | O_DIRECTORY | O_CLOEXEC)) < 0) return -1;
	}
	if (flags & O_PATH) flags &= O_PATH | O_DIRECTORY | O_NOFOLLOW;
	struct open_how h = { .flags = (flags & OPEN_OK) | O_CLOEXEC, .resolve = RESOLVE_NO_MAGICLINKS };
	if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) h.mode = mode & 07777;
	int fd = syscall(SYS_openat2, base, path, &h, sizeof h), e = errno;
	if (base != AT_FDCWD) close(base);
	errno = e; return fd;
}
static mode_t umask_of(pid_t pid) {
	char p[64], line[128]; unsigned u = 077; snprintf(p, sizeof p, "/proc/%d/status", pid);
	FILE *f = fopen(p, "re"); if (!f) return u;
	while (fgets(line, sizeof line, f)) if (sscanf(line, "Umask: %o", &u) == 1) break;
	fclose(f); return u;
}
static int serve_view(struct rule *r) {
	int m = memfd_create("aegis-view", MFD_CLOEXEC | MFD_ALLOW_SEALING); if (m < 0) return -1;
	for (size_t o = 0; o < r->len;) { ssize_t w = write(m, r->data + o, r->len - o); if (w <= 0) { close(m); return -1; } o += w; }
	fcntl(m, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
	char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", m);
	int fd = open(p, O_RDONLY | O_CLOEXEC); close(m); return fd;
}
struct job { struct seccomp_notif q; char path[PATH_MAX]; int dirfd, flags; mode_t mode; };
/* Git would store the redacted copy in history as if it were the user's code. */
static int is_git(pid_t pid) {
	char p[64], e[PATH_MAX]; snprintf(p, sizeof p, "/proc/%d/exe", pid); ssize_t n = readlink(p, e, sizeof e - 1);
	if (n <= 0) return 0;
	e[n] = 0; char *b = strrchr(e, '/'); return b && !strncmp(b + 1, "git", 3);
}
static void finish_open(struct job *j, int fd) {
	pid_t pid = j->q.pid; uint64_t id = j->q.id; int fl = j->flags, cx = !!(fl & O_CLOEXEC), err = 0;
	char real[PATH_MAX], own[64]; struct stat st;
	fd_path(fd, real, sizeof real); fstat(fd, &st);
	snprintf(own, sizeof own, "/proc/%d", me);
	if (under(real, own)) { eventf("FILE_DENIED", pid, "%s: supervisor state", j->path); close(fd); reply(id, EACCES, 0); return; }
	if (!S_ISREG(st.st_mode)) { give(id, fd, cx); close(fd); return; }
	int writes = (fl & O_ACCMODE) != O_RDONLY, reads = (fl & O_ACCMODE) != O_WRONLY;
	int conf; struct rule *r = lookup(fd, real, &conf);
	if (r && r->kind == K_DENY) { eventf("FILE_DENIED", pid, "%s: use the masked document tool", real); close(fd); reply(id, EACCES, 0); return; }
	if (r && r->kind == K_VIEW) {
		close(fd);
		if (conf) { pthread_mutex_lock(&mu); err = taint_locked(pid, real); pthread_mutex_unlock(&mu); if (err) { reply(id, EACCES, 0); return; } }
		if (writes) { eventf("FILE_DENIED", pid, "%s: has protected blocks, edit it through write_code", real); reply(id, EACCES, 0); return; }
		if (is_git(pid)) { eventf("FILE_DENIED", pid, "%s: has protected blocks, so Git cannot store it from here; commit it yourself", real); reply(id, EACCES, 0); return; }
		if ((fd = serve_view(r)) < 0) { reply(id, EACCES, 0); return; }
		eventf("VIEW_SERVED", pid, "%s: redacted copy", real); give(id, fd, cx); close(fd); return;
	}
	pthread_mutex_lock(&mu);
	if (reads && (conf || has_taint(fd))) err = taint_locked(pid, real);
	if (!err && writes) { err = track_write(fd); if (!err && tainted && stamp(fd)) err = errno; }
	pthread_mutex_unlock(&mu);
	if (!err && (fl & O_TRUNC) && writes && ftruncate(fd, 0)) err = errno;
	if (err) { eventf("FILE_DENIED", pid, "%s: %s", real, strerror(err)); reply(id, EACCES, 0); }
	else give(id, fd, cx);
	close(fd);
}
static void *slow_open(void *a) { /* pipes can block, so they must not hold up the main loop */
	struct job *j = a; int fd = resolve(j->q.pid, j->dirfd, j->path, j->flags & ~(O_TRUNC | O_CREAT), 0);
	if (fd < 0) reply(j->q.id, errno, 0); else finish_open(j, fd);
	free(j); return NULL;
}
static void spawn(void *(*fn)(void *), void *arg, uint64_t id) {
	pthread_t t; if (pthread_create(&t, NULL, fn, arg)) { free(arg); reply(id, EAGAIN, 0); } else pthread_detach(t);
}
static void on_open(struct seccomp_notif *q, int dirfd, uint64_t addr, int flags, mode_t mode) {
	/* O_PATH descriptors cannot be injected and carry no content: reading through one means
	 * reopening it, which comes back here. */
	if (flags & O_PATH) { reply(q->id, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE); return; }
	struct job j = { .q = *q, .dirfd = dirfd, .flags = flags, .mode = mode };
	int e = peek_path(q->pid, addr, j.path); if (e) { reply(q->id, e, 0); return; }
	if (!alive(q->id)) return;
	int p = resolve(q->pid, dirfd, j.path, O_PATH, 0); struct stat st;
	if (p >= 0) { int fifo = !fstat(p, &st) && S_ISFIFO(st.st_mode); close(p);
		if (fifo) { struct job *h = malloc(sizeof j); if (!h) { reply(q->id, ENOMEM, 0); return; } *h = j; spawn(slow_open, h, q->id); return; } }
	int creates = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE;
	if (creates) umask(umask_of(q->pid));
	int fd = resolve(q->pid, dirfd, j.path, flags & ~O_TRUNC, mode);
	if (fd < 0) {
		int er = errno == ELOOP && !(flags & O_NOFOLLOW) ? EACCES : errno;
		if (er == EACCES && strcmp(j.path, "/dev/tty")) eventf("FILE_DENIED", q->pid, "%s: outside the sandbox", j.path);
		reply(q->id, er, 0); return;
	}
	finish_open(&j, fd);
}

/* ---- network ---- */
static struct in6_addr own[64]; static int nown; /* this machine's addresses, IPv4 in mapped form */
static struct in6_addr mapped(struct in_addr v4) { struct in6_addr m = { .s6_addr = { [10] = 0xff, [11] = 0xff } }; memcpy(m.s6_addr + 12, &v4, 4); return m; }
static void load_own(void) {
	struct ifaddrs *l, *i; if (getifaddrs(&l)) die("getifaddrs");
	for (i = l; i && nown < 64; i = i->ifa_next) {
		if (!i->ifa_addr) continue;
		if (i->ifa_addr->sa_family == AF_INET) own[nown++] = mapped(((struct sockaddr_in *)i->ifa_addr)->sin_addr);
		else if (i->ifa_addr->sa_family == AF_INET6) own[nown++] = ((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr;
	}
	freeifaddrs(l);
}
static int is_own(struct in6_addr a) { for (int i = 0; i < nown; i++) if (!memcmp(&own[i], &a, sizeof a)) return 1; return 0; }
static int is_loopback(const struct sockaddr_storage *a, int *port, char *txt, size_t n) {
	char ip[64] = "?"; int lo = 0; *port = 0;
	if (a->ss_family == AF_INET) {
		const struct sockaddr_in *s = (const void *)a; uint32_t h = ntohl(s->sin_addr.s_addr);
		lo = (h >> 24) == 127 || (h >> 24) == 0 || is_own(mapped(s->sin_addr)); *port = ntohs(s->sin_port); inet_ntop(AF_INET, &s->sin_addr, ip, sizeof ip);
	} else if (a->ss_family == AF_INET6) {
		const struct sockaddr_in6 *s = (const void *)a; const uint8_t *b = s->sin6_addr.s6_addr;
		lo = IN6_IS_ADDR_LOOPBACK(&s->sin6_addr) || IN6_IS_ADDR_UNSPECIFIED(&s->sin6_addr) || (IN6_IS_ADDR_V4MAPPED(&s->sin6_addr) && (b[12] == 127 || b[12] == 0)) || is_own(s->sin6_addr);
		*port = ntohs(s->sin6_port); inet_ntop(AF_INET6, &s->sin6_addr, ip, sizeof ip);
	}
	snprintf(txt, n, "%s:%d", ip, *port); return lo;
}
static int addr_blocked(const struct sockaddr_storage *a, char *txt, size_t n) {
	int port, lo = is_loopback(a, &port, txt, n);
	if (a->ss_family != AF_INET && a->ss_family != AF_INET6) return a->ss_family != AF_UNSPEC;
	if (!lo || port == 53) return 0;
	for (int i = 0; i < nports; i++) if (ports[i] == port) return 0;
	return 1; /* host-local services (databases, model servers) are not the agent's to call */
}
static void on_socket(struct seccomp_notif *q) {
	int dom = q->data.args[0], type = q->data.args[1], proto = q->data.args[2], t = type & 0xf;
	if (dom == AF_UNIX) eventf("IPC_REFUSED", q->pid, "unix socket refused: host services are off limits");
	if (dom != AF_INET && dom != AF_INET6) { reply(q->id, dom == AF_NETLINK ? EAFNOSUPPORT : EACCES, 0); return; }
	if (!((t == SOCK_STREAM && (!proto || proto == IPPROTO_TCP)) || (t == SOCK_DGRAM && (!proto || proto == IPPROTO_UDP)))) { reply(q->id, EACCES, 0); return; }
	pthread_mutex_lock(&mu);
	if (tainted || net_off || nsocks == (int)(sizeof socks / sizeof *socks)) {
		eventf("NET_BLOCKED", q->pid, "%s socket refused: %s", t == SOCK_STREAM ? "TCP" : "UDP", tainted ? "session is TAINTED" : net_off ? "network is off for this run" : "too many sockets");
		pthread_mutex_unlock(&mu); reply(q->id, EACCES, 0); return;
	}
	int fd = socket(dom, type | SOCK_CLOEXEC, proto); struct stat st;
	if (fd < 0) { int e = errno; pthread_mutex_unlock(&mu); reply(q->id, e, 0); return; }
	fstat(fd, &st); socks[nsocks].fd = fd; socks[nsocks].ino = st.st_ino; socks[nsocks++].missed = 0;
	give(q->id, fd, !!(type & SOCK_CLOEXEC));
	pthread_mutex_unlock(&mu);
}
struct cjob { uint64_t id; int fd; };
static void *wait_connect(void *a) {
	struct cjob *j = a; struct pollfd p = { j->fd, POLLOUT, 0 }; int e = 0; socklen_t n = sizeof e;
	if (poll(&p, 1, 30000) <= 0) e = ETIMEDOUT; else getsockopt(j->fd, SOL_SOCKET, SO_ERROR, &e, &n);
	pthread_mutex_lock(&mu); if (tainted) { shutdown(j->fd, SHUT_RDWR); if (!e) e = EACCES; } pthread_mutex_unlock(&mu);
	close(j->fd); reply(j->id, e, 0); free(j); return NULL;
}
static void on_connect(struct seccomp_notif *q) {
	struct sockaddr_storage a = {0}; size_t n = q->data.args[2]; char txt[96];
	if (n > sizeof a) { reply(q->id, EINVAL, 0); return; }
	if (n < 2 || peek(q->pid, q->data.args[1], &a, n) != (ssize_t)n) { reply(q->id, EFAULT, 0); return; }
	int fd = grab_fd(q->pid, q->data.args[0]); if (fd < 0) { reply(q->id, EACCES, 0); return; }
	if (!alive(q->id)) { close(fd); return; }
	pthread_mutex_lock(&mu);
	int blocked = addr_blocked(&a, txt, sizeof txt);
	if (tainted || net_off || blocked) {
		eventf("NET_BLOCKED", q->pid, "connect %s refused: %s", txt, tainted ? "session is TAINTED" : net_off ? "network is off for this run" : "host-local service");
		pthread_mutex_unlock(&mu); close(fd); reply(q->id, EACCES, 0); return;
	}
	/* started under the lock without blocking, so a taint flip can never be overtaken by a connect */
	int fl = fcntl(fd, F_GETFL); fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	int e = connect(fd, (void *)&a, n) ? errno : 0; fcntl(fd, F_SETFL, fl);
	if (a.ss_family != AF_UNSPEC) eventf("NET_ALLOWED", q->pid, "connect %s", txt);
	pthread_mutex_unlock(&mu);
	if (e == EINPROGRESS && !(fl & O_NONBLOCK)) {
		struct cjob *j = malloc(sizeof *j); if (j) { j->id = q->id; j->fd = fd; spawn(wait_connect, j, q->id); return; } e = ENOMEM;
	}
	close(fd); reply(q->id, e, 0);
}
static void on_send(struct seccomp_notif *q) {
	int fd = grab_fd(q->pid, q->data.args[0]), dom = 0; socklen_t n = sizeof dom;
	if (fd < 0) { reply(q->id, EACCES, 0); return; }
	int bad = getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &n); close(fd);
	if (bad) { reply(q->id, ENOTSOCK, 0); return; }
	if (dom == AF_UNIX) { reply(q->id, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE); return; } /* own socketpairs only */
	struct sockaddr_storage a = {0}; char txt[96] = "connected peer"; uint64_t ap = 0; uint32_t al = 0;
	if (q->data.nr == SYS_sendto) { ap = q->data.args[4]; al = q->data.args[5]; }
	else { struct msghdr m; if (peek(q->pid, q->data.args[1], &m, sizeof m) == sizeof m) { ap = (uint64_t)m.msg_name; al = m.msg_namelen; } }
	int blocked = 0;
	if (ap && al >= 2 && al <= sizeof a) { if (peek(q->pid, ap, &a, al) != al) { reply(q->id, EFAULT, 0); return; } blocked = addr_blocked(&a, txt, sizeof txt) || a.ss_family == AF_UNSPEC; }
	pthread_mutex_lock(&mu); int t = tainted; pthread_mutex_unlock(&mu);
	if (t || net_off || blocked) { eventf("NET_BLOCKED", q->pid, "send to %s refused%s", txt, t ? ": session is TAINTED" : ""); reply(q->id, EACCES, 0); return; }
	/* Safe to continue: if the session taints meanwhile, the socket is already shut down
	 * before any confidential descriptor is handed out. */
	reply(q->id, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
}
static void on_exec(struct seccomp_notif *q) {
	char path[PATH_MAX], real[PATH_MAX]; int e = peek_path(q->pid, q->data.args[0], path);
	if (e) { reply(q->id, e, 0); return; }
	int fd = resolve(q->pid, AT_FDCWD, path, O_PATH, 0);
	if (fd >= 0) {
		fd_path(fd, real, sizeof real); int conf; lookup(fd, real, &conf);
		pthread_mutex_lock(&mu); if (has_taint(fd) || conf) taint_locked(q->pid, real); pthread_mutex_unlock(&mu);
		close(fd);
	}
	reply(q->id, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
}
/* A running program built from confidential data taints the session at its next call. */
static void check_exe(pid_t pid) {
	char p[64]; if (tainted) return; snprintf(p, sizeof p, "/proc/%d/exe", pid);
	if (getxattr(p, X_TAINT, NULL, 0) >= 0) { pthread_mutex_lock(&mu); taint_locked(pid, "running a program built from confidential data"); pthread_mutex_unlock(&mu); }
}

/* ---- process bookkeeping ---- */
static int ppid_of(int pid) {
	char p[64], b[512]; snprintf(p, sizeof p, "/proc/%d/stat", pid); int f = open(p, O_RDONLY | O_CLOEXEC); if (f < 0) return -1;
	ssize_t n = read(f, b, sizeof b - 1); close(f); if (n <= 0) return -1; b[n] = 0;
	char *c = strrchr(b, ')'); int pp = -1; if (c) sscanf(c + 1, " %*c %d", &pp); return pp;
}
static int descends(int pid) { for (int i = 0; i < 64 && pid > 1; i++) { pid = ppid_of(pid); if (pid == me) return 1; } return 0; }
static void each_proc(void (*fn)(int)) {
	DIR *d = opendir("/proc"); struct dirent *e; if (!d) return;
	while ((e = readdir(d))) { int p = atoi(e->d_name); if (p > 1 && p != me && descends(p)) fn(p); }
	closedir(d);
}
static void kill_one(int p) { kill(p, SIGKILL); }
static void mark_socks(int pid) {
	char p[300], l[64]; snprintf(p, sizeof p, "/proc/%d/fd", pid); DIR *d = opendir(p); struct dirent *e; if (!d) return;
	while ((e = readdir(d))) {
		snprintf(p, sizeof p, "/proc/%d/fd/%s", pid, e->d_name); ssize_t n = readlink(p, l, sizeof l - 1); unsigned long ino;
		if (n > 0) { l[n] = 0; if (sscanf(l, "socket:[%lu]", &ino) == 1) for (int i = 0; i < nsocks; i++) if (socks[i].ino == ino) socks[i].missed = -1; }
	}
	closedir(d);
}
/* The supervisor's duplicate would keep a connection open after the program closed it. */
static void reap_socks(void) {
	pthread_mutex_lock(&mu);
	if (nsocks) {
		each_proc(mark_socks);
		for (int i = 0; i < nsocks;) {
			if (++socks[i].missed >= 2) { shutdown(socks[i].fd, SHUT_RDWR); close(socks[i].fd); socks[i] = socks[--nsocks]; } else i++;
		}
	}
	pthread_mutex_unlock(&mu);
}

static void add_rule(enum kind k, const char *path, const char *viewfile) {
	rules = realloc(rules, (nrules + 1) * sizeof *rules); if (!rules) die("realloc");
	struct rule *r = &rules[nrules++]; memset(r, 0, sizeof *r); r->kind = k; r->path = strdup(path);
	struct stat st; if (!stat(path, &st)) { r->dev = st.st_dev; r->ino = st.st_ino; }
	if (viewfile) {
		int f = open(viewfile, O_RDONLY); if (f < 0 || fstat(f, &st)) die(viewfile);
		r->data = malloc(st.st_size + 1); r->len = 0; ssize_t n;
		while ((n = read(f, r->data + r->len, st.st_size - r->len)) > 0) r->len += n;
		close(f);
	}
}
static void load_rules(const char *file) { /* lines: conf|deny|view <TAB> path [<TAB> viewfile] */
	FILE *f = fopen(file, "re"); if (!f) die(file); char *line = NULL; size_t cap = 0; ssize_t n;
	while ((n = getline(&line, &cap, f)) > 0) {
		line[strcspn(line, "\n")] = 0; char *k = strtok(line, "\t"), *p = strtok(NULL, "\t"), *v = strtok(NULL, "\t");
		if (!k || !p) continue;
		if (!strcmp(k, "conf")) add_rule(K_CONF, p, NULL); else if (!strcmp(k, "deny")) add_rule(K_DENY, p, NULL);
		else if (!strcmp(k, "view") && v) add_rule(K_VIEW, p, v); else { errno = EINVAL; die("bad rule line"); }
	}
	free(line); fclose(f);
}
/* A runaway command must not take the desktop down with it: allow 1000 tasks beyond what the user already runs. */
static rlim_t task_limit(void) {
	DIR *d = opendir("/proc"); struct dirent *e; rlim_t n = 1000; char p[300], line[128]; if (!d) return n;
	while ((e = readdir(d))) {
		if (atoi(e->d_name) < 1) continue;
		snprintf(p, sizeof p, "/proc/%s/status", e->d_name); FILE *f = fopen(p, "re"); if (!f) continue;
		unsigned uid = -1, t = 0;
		while (fgets(line, sizeof line, f)) { sscanf(line, "Uid: %u", &uid); if (sscanf(line, "Threads: %u", &t) == 1) break; }
		fclose(f); if (uid == getuid()) n += t;
	}
	closedir(d); return n;
}
int main(int argc, char **argv) {
	const char *cwd = NULL; int i = 1;
	static const char *sys[] = { "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/sys/devices/system/cpu", "/run/systemd/resolve/stub-resolv.conf" };
	for (size_t k = 0; k < sizeof sys / sizeof *sys; k++) ro[nro++] = sys[k];
	for (; i < argc && strcmp(argv[i], "--"); i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : "";
		if (!strcmp(a, "--tainted")) tainted = 1; else if (!strcmp(a, "--no-net")) net_off = 1;
		else if (!strcmp(a, "--rw") && nrw < 8) { if (!cwd) cwd = v; rw[nrw++] = v; i++; }
		else if (!strcmp(a, "--ro") && nro < 64) { ro[nro++] = v; i++; }
		else if (!strcmp(a, "--rules")) { load_rules(v); i++; }
		else if (!strcmp(a, "--events-fd")) { evfd = atoi(v); i++; }
		else if (!strcmp(a, "--loopback-port") && nports < 32) { ports[nports++] = atoi(v); i++; }
		else if (!strcmp(a, "--timeout")) { timeout_s = atoi(v); i++; }
		else { fprintf(stderr, "aegis-run: bad option %s\n", a); return 125; }
	}
	if (i + 1 >= argc || !cwd) { fprintf(stderr, "usage: aegis-run --rw WORKSPACE [--rw TMP] [--rules FILE] [--events-fd N] [--tainted] [--no-net] [--loopback-port P] [--timeout S] -- cmd...\n"); return 125; }
	argv += i + 1; me = getpid();
	abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 4) { fprintf(stderr, "aegis-run: needs Landlock ABI 4+ (Linux 6.7), found %d\n", abi); return 125; }
	struct rlimit rl; getrlimit(RLIMIT_NOFILE, &rl); struct rlimit childrl = rl; rl.rlim_cur = rl.rlim_max; setrlimit(RLIMIT_NOFILE, &rl);
	if (evfd >= 0) fcntl(evfd, F_SETFD, FD_CLOEXEC);
	if (chdir(cwd)) die(cwd);
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_CHILD_SUBREAPER, 1)) die("prctl");
	signal(SIGPIPE, SIG_IGN);
	load_own(); rlim_t tl = task_limit(); struct rlimit tasks = { tl, tl };
	confine_files(); /* applies to the supervisor too: it cannot open what the command may not */
	int pp[2]; if (pipe2(pp, O_CLOEXEC)) die("pipe");
	if ((child = fork()) < 0) die("fork");
	if (!child) {
		prctl(PR_SET_PDEATHSIG, SIGKILL); setsid(); setrlimit(RLIMIT_NOFILE, &childrl);
		struct rlimit z = {0}; setrlimit(RLIMIT_CORE, &z); setrlimit(RLIMIT_NPROC, &tasks);
		struct rlimit fsz = { 512 << 20, 512 << 20 }; setrlimit(RLIMIT_FSIZE, &fsz); signal(SIGPIPE, SIG_DFL);
		int nul = open("/dev/null", O_RDONLY); dup2(nul, 0);
		confine_child(); int l = install_filter();
		if (write(pp[1], &l, sizeof l) < 0 || l < 0) _exit(125);
		close_range(3, ~0U, CLOSE_RANGE_CLOEXEC);
		execvp(argv[0], argv); fprintf(stderr, "aegis-run: %s: %s\n", argv[0], strerror(errno)); _exit(127);
	}
	int remote; close(pp[1]); if (read(pp[0], &remote, sizeof remote) != sizeof remote || remote < 0) { errno = EPERM; die("sandbox setup failed in child"); }
	int cp = syscall(SYS_pidfd_open, child, 0); lfd = syscall(SYS_pidfd_getfd, cp, remote, 0); if (lfd < 0) die("listener");
	eventf("RUN_START", child, "landlock abi %d, %s%s", abi, tainted ? "TAINTED" : "CLEAN", net_off ? ", network off" : "");
	uint64_t t0 = now(), last = t0; int status = 0, done = 0, timedout = 0;
	while (!done) {
		struct pollfd p[2] = { { lfd, POLLIN, 0 }, { cp, POLLIN, 0 } };
		poll(p, 2, 50); uint64_t t = now();
		if (p[0].revents & POLLIN) {
			struct seccomp_notif q; memset(&q, 0, sizeof q);
			if (!ioctl(lfd, SECCOMP_IOCTL_NOTIF_RECV, &q)) {
				check_exe(q.pid); uint64_t *a = (uint64_t *)q.data.args;
				switch (q.data.nr) {
				case SYS_openat: on_open(&q, (int)a[0], a[1], (int)a[2], a[3]); break;
				case SYS_open: on_open(&q, AT_FDCWD, a[0], (int)a[1], a[2]); break;
				case SYS_creat: on_open(&q, AT_FDCWD, a[0], O_CREAT | O_WRONLY | O_TRUNC, a[1]); break;
				case SYS_socket: on_socket(&q); break;
				case SYS_connect: on_connect(&q); break;
				case SYS_execve: on_exec(&q); break;
				default: on_send(&q);
				}
				n_notif++; ns_total += now() - t;
			}
		}
		if (t - last > 50000000ull) { reap_socks(); last = t; int s; pid_t w; while ((w = waitpid(-1, &s, WNOHANG)) > 0) if (w == child) { status = s; done = 1; } }
		else if (p[1].revents & POLLIN && !(p[0].revents & POLLIN)) { if (waitpid(child, &status, 0) == child) done = 1; }
		if (!done && timeout_s && t - t0 > timeout_s * 1000000000ull) { timedout = done = 1; }
	}
	/* nothing outlives the run */
	for (int k = 0; k < 100; k++) { each_proc(kill_one); while (waitpid(-1, NULL, WNOHANG) > 0) {} if (waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD) break; usleep(5000); }
	int code = timedout ? 124 : WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
	eventf("RUN_END", me, "exit=%d state=%s calls=%lu avg_us=%.1f%s", code, tainted ? "TAINTED" : "CLEAN", n_notif, n_notif ? ns_total / 1000.0 / n_notif : 0, timedout ? " timed out" : "");
	return code;
}
