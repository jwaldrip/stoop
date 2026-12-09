#pragma D option quiet
#pragma D option strsize=1024
#pragma D option switchrate=10ms
#pragma D option dynvarsize=16m

int tree[pid_t];
uint64_t image[pid_t];
uint64_t watched[pid_t];
int unmatched[pid_t];

/* This is a separate DTrace consumer. It never changes the recorder's program or verdict. */
BEGIN
{
    tree[$1] = 1;
    printf("SREADY root=%d timestamp=%llu\n", (int)$1, timestamp);
}

proc:::create
/tree[pid] && arg0 != 0/
{
    tree[args[0]->pr_pid] = 1;
    image[args[0]->pr_pid] = image[args[0]->pr_pid] + 1;
    printf("SPAWN ts=%llu parent=%d child=%d tid=%llu\n", timestamp, pid,
        args[0]->pr_pid, (uint64_t)tid);
}

proc:::exec-success
/tree[pid]/
{
    image[pid] = image[pid] + 1;
    printf("SEXEC ts=%llu pid=%d tid=%llu image=%d exec=%s\n", timestamp,
        pid, (uint64_t)tid, (int)image[pid], execname);
}

proc:::exit
/tree[pid]/
{
    printf("SEXIT ts=%llu pid=%d tid=%llu image=%d exec=%s\n", timestamp,
        pid, (uint64_t)tid, (int)image[pid], execname);
    tree[pid] = 0;
}

/* Define the thread-local before the wildcard clause reads it. */
syscall::open:entry
/0/
{
    self->active = 0;
    self->intervening = 0;
    self->path = (uint64_t)0;
}

syscall:::entry
/self->active/
{
    self->intervening = self->intervening + 1;
    printf("SINTERVENE ts=%llu pid=%d tid=%llu call=%s saved=0x%llx\n",
        timestamp, pid, (uint64_t)tid, probefunc, self->path);
}

syscall::open:entry,
syscall::open_nocancel:entry
/tree[pid] && arg0 != 0 && (execname == "node" || execname == "cargo" || execname == "python3.14" || execname == "bash" || execname == "dtprobe")/
{
    self->active = 1;
    self->entry = timestamp;
    self->path = (uint64_t)arg0;
    self->flags = (int)arg1;
    self->which = probefunc == "open" ? 1 : 2;
    self->entry_image = image[pid];
    self->intervening = 0;
    self->phase = 0;
    self->return_fault = 0;
    self->entry_fault = 0;
    self->entry_ok = 0;
    self->first_ok = 0;
    self->comm_ok = 0;
}

syscall::openat:entry,
syscall::openat_nocancel:entry
/tree[pid] && arg1 != 0 && (execname == "node" || execname == "cargo" || execname == "python3.14" || execname == "bash" || execname == "dtprobe")/
{
    self->active = 1;
    self->entry = timestamp;
    self->path = (uint64_t)arg1;
    self->flags = (int)arg2;
    self->which = probefunc == "openat" ? 3 : 4;
    self->entry_image = image[pid];
    self->intervening = 0;
    self->phase = 0;
    self->return_fault = 0;
    self->entry_fault = 0;
    self->entry_ok = 0;
    self->first_ok = 0;
    self->comm_ok = 0;
}

/* ERROR reads no user memory. Phase 1 is the copied return read; 4 is a control entry read. */
dtrace:::ERROR
/self->active/
{
    printf("SERROR ts=%llu pid=%d tid=%llu phase=%d epid=%d action=%d offset=%d fault=%d address=0x%llx saved=0x%llx\n",
        timestamp, pid, (uint64_t)tid, (int)self->phase, (int)arg1,
        (int)arg2, (int)arg3, (int)arg4, arg5, self->path);
}

dtrace:::ERROR
/self->active && self->phase == 1/
{
    self->return_fault = 1;
    watched[pid] = self->path / 16384;
}

dtrace:::ERROR
/self->active && self->phase == 4/
{
    self->entry_fault = 1;
}

/* The extra entry read is limited to the standalone control, never the recorder workload. */
syscall::open:entry,
syscall::open_nocancel:entry
/self->active && execname == "dtprobe"/
{
    self->phase = 4;
    this->path = copyinstr(self->path);
    self->entry_ok = 1;
    self->phase = 0;
}

syscall::open:return,
syscall::open_nocancel:return,
syscall::openat:return,
syscall::openat_nocancel:return
/tree[pid] && !self->active && unmatched[pid] < 2 && (execname == "node" || execname == "cargo" || execname == "python3.14" || execname == "bash" || execname == "dtprobe")/
{
    unmatched[pid] = unmatched[pid] + 1;
    printf("SNOENTRY ts=%llu pid=%d tid=%llu exec=%s call=%s errno=%d\n",
        timestamp, pid, (uint64_t)tid, execname, probefunc, (int)errno);
}

/* This has the same saved-pointer and non-truncating predicate as the recorder. */
syscall::open:return,
syscall::open_nocancel:return,
syscall::openat:return,
syscall::openat_nocancel:return
/self->active && (self->flags & 0x400) == 0/
{
    self->phase = 1;
    this->path = copyinstr(self->path);
}

/* These follow-up reads run only after a sidecar return fault, in the same probe firing. */
syscall::open:return,
syscall::open_nocancel:return,
syscall::openat:return,
syscall::openat_nocancel:return
/self->active && self->return_fault/
{
    self->phase = 2;
    this->first = (char *)copyin(self->path, 1);
    self->first_ok = 1;
}

syscall::open:return,
syscall::open_nocancel:return,
syscall::openat:return,
syscall::openat_nocancel:return
/self->active && self->return_fault/
{
    self->phase = 3;
    this->comm = (char *)copyin(0xfffffc000, 1);
    self->comm_ok = 1;
}

syscall::open:return,
syscall::open_nocancel:return,
syscall::openat:return,
syscall::openat_nocancel:return
/self->active/
{
    printf("SRET ts=%llu pid=%d tid=%llu exec=%s call=%s entry=%llu ptr=0x%llx which=%d flags=%d result=%d errno=%d fault=%d firstok=%d commok=%d entryfault=%d entryok=%d intervening=%d image_entry=%d image_return=%d alive=%d\n",
        timestamp, pid, (uint64_t)tid, execname, probefunc, self->entry,
        self->path, (int)self->which, (int)self->flags, (int)arg0, (int)errno,
        (int)self->return_fault, (int)self->first_ok, (int)self->comm_ok,
        (int)self->entry_fault, (int)self->entry_ok, (int)self->intervening,
        (int)self->entry_image, (int)image[pid], (int)tree[pid]);
    self->active = 0;
    self->phase = 0;
}

/* Record VM operations in target processes; entry alone does not establish success. */
syscall::mmap:entry,
syscall::munmap:entry,
syscall::mprotect:entry,
syscall::madvise:entry
/tree[pid] && (execname == "node" || execname == "cargo" || execname == "python3.14" || execname == "bash" || execname == "dtprobe")/
{
    printf("SVM ts=%llu pid=%d tid=%llu call=%s address=0x%llx length=%llu arg2=%llu arg3=%llu\n",
        timestamp, pid, (uint64_t)tid, probefunc, (uint64_t)arg0,
        (uint64_t)arg1, (uint64_t)arg2, (uint64_t)arg3);
}

syscall::mmap:return,
syscall::munmap:return,
syscall::mprotect:return,
syscall::madvise:return
/tree[pid] && (execname == "node" || execname == "cargo" || execname == "python3.14" || execname == "bash" || execname == "dtprobe")/
{
    printf("SVMRET ts=%llu pid=%d tid=%llu call=%s arg0=0x%llx arg1=0x%llx errno=%d\n",
        timestamp, pid, (uint64_t)tid, probefunc, (uint64_t)arg0,
        (uint64_t)arg1, (int)errno);
}

/* Optional probes are enabled only where the runner exposes them. */
fbt::arm_fast_fault:entry
/watched[pid] != 0 && ((uint64_t)arg1 / 16384) == watched[pid]/
{
    printf("SFAST ts=%llu pid=%d tid=%llu address=0x%llx arg2=0x%llx arg3=0x%llx\n",
        timestamp, pid, (uint64_t)tid, (uint64_t)arg1, (uint64_t)arg2, (uint64_t)arg3);
    watched[pid] = 0;
}

vminfo:::real_fault
/watched[pid] != 0 && ((uint64_t)arg0 / 16384) == watched[pid]/
{
    printf("SREAL ts=%llu pid=%d tid=%llu address=0x%llx arg1=0x%llx arg2=0x%llx\n",
        timestamp, pid, (uint64_t)tid, (uint64_t)arg0, (uint64_t)arg1, (uint64_t)arg2);
    watched[pid] = 0;
}
