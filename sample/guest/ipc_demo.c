/* Benign workload of the vol3-ipc memory sample: builds a known population of System V shared memory segments,
 * message queues and semaphore sets and POSIX message queues, in the initial IPC namespace and in a second one,
 * and prints what it did (TRUTH lines on the console). Every payload it stores in the kernel is also written to
 * /run/payload/<name>, so the init script can print its sha256. The role comes from argv[0] (see the Dockerfile).
 * Nothing here reads secrets or talks to the network. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE 4096

static const char *role;
static char ns[64];

static void die(const char *what) {
    printf("GUEST_FAILED %s %s: %s\n", role, what, strerror(errno));
    fflush(stdout);
    exit(1);
}

/* Deterministic, readable payload: "<tag> <offset>\n" lines, the last one cut at len. */
static void fill(char *buf, size_t len, const char *tag) {
    size_t off = 0;
    char line[64];
    while (off < len) {
        int n = snprintf(line, sizeof line, "%s %06zu\n", tag, off);
        size_t k = (size_t)n < len - off ? (size_t)n : len - off;
        memcpy(buf + off, line, k);
        off += k;
    }
}

static void save(const char *name, const void *buf, size_t len) {
    char path[160];
    snprintf(path, sizeof path, "/run/payload/%s", name);
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(buf, 1, len, f) != len || fclose(f))
        die(path);
}

static void ns_name(void) {
    ssize_t n = readlink("/proc/self/ns/ipc", ns, sizeof ns - 1);
    if (n < 0)
        die("readlink ns");
    ns[n] = 0;
}

/* System V shared memory: A full, B with holes (pages 1 and 3 never touched), C removed while attached. */
static void shm_role(const char *prefix, key_t base, int only_one) {
    struct { const char *label; key_t key; size_t size; } seg[] = {
        {"A", base + 0x01, 2 * PAGE}, {"B", base + 0x02, 3 * PAGE + 100}, {"C", base + 0x03, PAGE}};
    int count = only_one ? 1 : 3;
    for (int i = 0; i < count; i++) {
        int id = shmget(seg[i].key, seg[i].size, IPC_CREAT | IPC_EXCL | (i == 1 ? 0600 : 0640));
        if (id < 0)
            die("shmget");
        char *p = shmat(id, NULL, 0);
        if (p == (void *)-1)
            die("shmat");
        char *want = calloc(1, seg[i].size);
        char tag[32];
        snprintf(tag, sizeof tag, "%s-shm-%s", prefix, seg[i].label);
        if (i == 1) {  /* write pages 0 and 2 only: never read the mapping, a read fault would fill the holes */
            fill(want, PAGE, tag);
            fill(want + 2 * PAGE, PAGE, tag);
            memcpy(p, want, PAGE);
            memcpy(p + 2 * PAGE, want + 2 * PAGE, PAGE);
        } else {
            fill(want, seg[i].size, tag);
            memcpy(p, want, seg[i].size);
        }
        char name[96];
        snprintf(name, sizeof name, "%s.shm.%s", prefix, seg[i].label);
        save(name, want, seg[i].size);
        printf("TRUTH shm role=%s pid=%d ns=%s label=%s key=0x%08x id=%d size=%zu payload=%s\n", role, getpid(), ns,
               seg[i].label, seg[i].key, id, seg[i].size, name);
        if (i == 2) {
            if (shmctl(id, IPC_RMID, NULL) < 0)
                die("IPC_RMID");
            printf("TRUTH shmrmid role=%s id=%d attached=1\n", role, id);
        }
        free(want);
    }
}

struct mbuf { long mtype; char mtext[8192]; };

static void msg_send(const char *prefix, const char *q, int id, long type, size_t len, int idx) {
    static struct mbuf m;
    char tag[48], name[96];
    snprintf(tag, sizeof tag, "%s-msg-%s-%d", prefix, q, idx);
    m.mtype = type;
    fill(m.mtext, len, tag);
    if (msgsnd(id, &m, len, IPC_NOWAIT) < 0)
        die("msgsnd");
    snprintf(name, sizeof name, "%s.msg.%s.%d", prefix, q, idx);
    save(name, m.mtext, len);
    printf("TRUTH msg role=%s pid=%d ns=%s queue=%s id=%d n=%d type=%ld size=%zu payload=%s\n", role, getpid(), ns, q,
           id, idx, type, len, name);
}

/* System V message queues: Q1 small messages (one received again), Q2 messages that need msg_msgseg segments. */
static void msg_role(const char *prefix, key_t base, int only_one) {
    int q1 = msgget(base + 0x11, IPC_CREAT | IPC_EXCL | 0640);
    if (q1 < 0)
        die("msgget");
    printf("TRUTH msgq role=%s pid=%d ns=%s queue=Q1 key=0x%08x id=%d\n", role, getpid(), ns, base + 0x11, q1);
    if (only_one) {
        msg_send(prefix, "Q1", q1, 5, 300, 0);
        return;
    }
    msg_send(prefix, "Q1", q1, 1, 40, 0);
    msg_send(prefix, "Q1", q1, 2, 64, 1);
    msg_send(prefix, "Q1", q1, 1, 200, 2);
    static struct mbuf m;
    ssize_t got = msgrcv(q1, &m, sizeof m.mtext, 2, IPC_NOWAIT);  /* takes n=1 out of the queue */
    if (got < 0)
        die("msgrcv");
    printf("TRUTH msgrcv role=%s queue=Q1 id=%d type=2 size=%zd gone=1\n", role, q1, got);
    int q2 = msgget(base + 0x12, IPC_CREAT | IPC_EXCL | 0600);
    if (q2 < 0)
        die("msgget");
    printf("TRUTH msgq role=%s pid=%d ns=%s queue=Q2 key=0x%08x id=%d\n", role, getpid(), ns, base + 0x12, q2);
    msg_send(prefix, "Q2", q2, 7, 6000, 0);  /* msg_msg + 1 msg_msgseg */
    msg_send(prefix, "Q2", q2, 3, 8192, 1);  /* msg_msg + 2 msg_msgseg (MSGMAX) */
    msg_send(prefix, "Q2", q2, 7, 100, 2);
}

union semun { int val; struct semid_ds *buf; unsigned short *array; };

static void sem_role(key_t base) {
    int s = semget(base + 0x21, 3, IPC_CREAT | IPC_EXCL | 0660);
    if (s < 0)
        die("semget");
    unsigned short init[3] = {1, 5, 42};
    if (semctl(s, 0, SETALL, (union semun){.array = init}) < 0)
        die("SETALL");
    struct sembuf op = {.sem_num = 2, .sem_op = 1, .sem_flg = 0};  /* sets sem_otime and sempid of sem 2 */
    if (semop(s, &op, 1) < 0)
        die("semop");
    unsigned short now[3];
    if (semctl(s, 0, GETALL, (union semun){.array = now}) < 0)
        die("GETALL");
    printf("TRUTH sem role=%s pid=%d ns=%s key=0x%08x id=%d nsems=3 vals=%u,%u,%u pids=%d,%d,%d\n", role, getpid(), ns,
           base + 0x21, s, now[0], now[1], now[2], semctl(s, 0, GETPID), semctl(s, 1, GETPID), semctl(s, 2, GETPID));
    int t = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
    if (t < 0 || semctl(t, 0, SETVAL, (union semun){.val = 7}) < 0)
        die("semget private");
    printf("TRUTH sem role=%s pid=%d ns=%s key=0x00000000 id=%d nsems=1 vals=%d pids=%d\n", role, getpid(), ns, t,
           semctl(t, 0, GETVAL), semctl(t, 0, GETPID));
}

static void mq_send1(const char *prefix, mqd_t q, const char *qname, unsigned prio, size_t len, int idx) {
    static char buf[8192];
    char tag[48], name[96];
    snprintf(tag, sizeof tag, "%s-mq-%s-%d", prefix, qname + 1, idx);
    fill(buf, len, tag);
    if (mq_send(q, buf, len, prio) < 0)
        die("mq_send");
    snprintf(name, sizeof name, "%s.mq.%s.%d", prefix, qname + 1, idx);
    save(name, buf, len);
    printf("TRUTH mqmsg role=%s pid=%d ns=%s queue=%s n=%d prio=%u size=%zu payload=%s\n", role, getpid(), ns,
           qname + 1, idx, prio, len, name);
}

static mqd_t mq_create(const char *name, long maxmsg, long msgsize) {
    struct mq_attr a = {.mq_maxmsg = maxmsg, .mq_msgsize = msgsize};
    mqd_t q = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0640, &a);
    if (q == (mqd_t)-1)
        die("mq_open");
    printf("TRUTH mq role=%s pid=%d ns=%s queue=%s maxmsg=%ld msgsize=%ld\n", role, getpid(), ns, name + 1, maxmsg,
           msgsize);
    return q;
}

/* POSIX message queues: /jobs with priorities (two messages share priority 5), /bulk with a message larger than a
 * page, /idle empty with a signal notification registered by this process. */
static void mq_role(const char *prefix, int only_one) {
    mqd_t jobs = mq_create("/jobs", 8, 256);
    if (only_one) {
        mq_send1(prefix, jobs, "/jobs", 3, 120, 0);
        return;
    }
    mq_send1(prefix, jobs, "/jobs", 1, 30, 0);
    mq_send1(prefix, jobs, "/jobs", 9, 50, 1);
    mq_send1(prefix, jobs, "/jobs", 5, 70, 2);
    mq_send1(prefix, jobs, "/jobs", 5, 90, 3);
    mqd_t bulk = mq_create("/bulk", 2, 8192);
    mq_send1(prefix, bulk, "/bulk", 0, 5000, 0);
    mqd_t idle = mq_create("/idle", 4, 128);
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR2};
    if (mq_notify(idle, &ev) < 0)
        die("mq_notify");
    printf("TRUTH mqnotify role=%s pid=%d queue=idle notify=%d signo=%d\n", role, getpid(), SIGEV_SIGNAL, SIGUSR2);
}

int main(int argc, char **argv) {
    (void)argc;
    role = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
    setvbuf(stdout, NULL, _IOLBF, 0);
    key_t base = 0x1a2b3c00;
    if (!strcmp(role, "ipc-ns2")) {
        /* A second IPC namespace (and a private mount namespace for its own /dev/mqueue) with the same keys and
         * queue names as the first one: the plugins must keep them apart. */
        if (unshare(CLONE_NEWIPC | CLONE_NEWNS) < 0)
            die("unshare");
        if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 || umount2("/dev/mqueue", MNT_DETACH) < 0 ||
            mount("mqueue", "/dev/mqueue", "mqueue", 0, NULL) < 0)
            die("mount mqueue");
        ns_name();
        shm_role("ns2", base, 1);
        msg_role("ns2", base, 1);
        mq_role("ns2", 1);
    } else {
        ns_name();
        if (!strcmp(role, "ipc-shm"))
            shm_role("init", base, 0);
        else if (!strcmp(role, "ipc-msg"))
            msg_role("init", base, 0);
        else if (!strcmp(role, "ipc-sem"))
            sem_role(base);
        else if (!strcmp(role, "ipc-mq"))
            mq_role("init", 0);
        else {
            errno = EINVAL;
            die("unknown role");
        }
    }
    printf("TRUTH done role=%s pid=%d\n", role, getpid());
    /* msg and sem roles exit: their objects outlive them (the last pids stay recorded). The others keep their
     * attachments, the mq notification and the second namespace alive. */
    if (!strcmp(role, "ipc-msg") || !strcmp(role, "ipc-sem"))
        return 0;
    for (;;)
        pause();
}
