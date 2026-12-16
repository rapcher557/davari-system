"""Runs only inside a dedicated disposable Railway sandbox. Never run on the web host."""
import os, sys, json, subprocess, time, resource, tempfile, ctypes as C, errno, stat, base64, re
from pathlib import Path
cg=Path('/sys/fs/cgroup')
root=Path('/tmp/rapcher-run')
src=root/'src'
out=root/'build'
os.umask(0o022)
def require(cond):
    if not cond: raise RuntimeError("Sandbox requirement missing")
require(os.getuid()==0 and (cg/'cgroup.controllers').exists())
(cg/'cgroup.subtree_control').write_text('+cpu +pids +memory')
if sys.argv[1]=='compile':
    root.mkdir(mode=0o755)
    src.mkdir()
    out.mkdir()
    os.chown(out,65534,65534)
def secfilter(build,fd):
    lib=C.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype=C.c_void_p
    ctx=C.c_void_p(lib.seccomp_init(0x00050000 | errno.EPERM))
    require(ctx.value)
    # Bubblewrap's PID 1 uses the same filter to reap the initial child.
    allowed="""wait4 waitid read write readv writev close fstat newfstatat statx lseek pread64
    mmap mprotect munmap brk rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack
    set_tid_address set_robust_list arch_prctl rseq prlimit64 getrandom getpid gettid
    getuid geteuid getgid getegid futex clock_gettime gettimeofday time clock_nanosleep
    nanosleep ioctl fcntl readlink readlinkat openat access faccessat faccessat2
    execve exit exit_group sched_getaffinity madvise mremap getrusage uname restart_syscall"""
    if build:
        allowed+="""
        stat lstat open dup dup2 dup3 pipe pipe2 getcwd getdents getdents64
        chdir fchdir chmod fchmod fchmodat unlink unlinkat mkdir mkdirat rename renameat
        renameat2 readlink wait4 waitid vfork fork clone clone3 getppid getpgrp setpgid
        sysinfo umask times truncate ftruncate pwrite64 copy_file_range statfs fstatfs
        poll ppoll select pselect6 rt_sigsuspend rt_sigpending kill tgkill close_range
        getrlimit setrlimit getgroups sched_yield fadvise64 sendfile"""
    for name in set(allowed.split()):
        n=lib.seccomp_syscall_resolve_name(name.encode())
        if n>=0: require(lib.seccomp_rule_add(ctx,0x7fff0000,n,0)==0)
    require(lib.seccomp_export_bpf(ctx,fd)==0)
    os.lseek(fd,0,0)
    lib.seccomp_release(ctx)
def stats(path):
    return {k:int(v) for k,v in (l.split() for l in path.read_text().splitlines())}
def run(cmd,build,raw,ms,mb):
    group=cg/('rapcher-'+os.urandom(8).hex())
    group.mkdir()
    for key,val in {'memory.max':mb*1048576,'memory.swap.max':0,'pids.max':32 if build else 4,'cpu.max':'100000 100000'}.items():
        (group/key).write_text(str(val))
    require((group/'cgroup.kill').exists() and (group/'memory.peak').exists())
    def enter():
        (group/'cgroup.procs').write_text(str(os.getpid()))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
        limit=33554432 if build else 1048577
        resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
    with tempfile.TemporaryFile() as filt,tempfile.TemporaryFile() as stdout,tempfile.TemporaryFile() as stderr:
        secfilter(build,filt.fileno())
        args=['bwrap','--unshare-user','--unshare-net','--unshare-ipc','--unshare-uts','--unshare-pid','--die-with-parent','--new-session','--clearenv','--setenv','PATH','/usr/bin','--uid','65534','--gid','65534','--cap-drop','ALL','--seccomp',str(filt.fileno())]
        if build:
            args+=['--ro-bind','/usr','/usr','--symlink','usr/bin','/bin','--symlink','usr/lib','/lib']
            if Path('/usr/lib64').exists(): args+=['--symlink','usr/lib64','/lib64']
            args+=['--dev','/dev','--perms','01777','--size','134217728','--tmpfs','/tmp','--ro-bind',str(src),'/src','--bind',str(out),'/out','--chdir','/src']
        else:
            args+=['--ro-bind',str(out/'answer'),'/answer']
        args+=['--remount-ro','/','--']+cmd
        inp=root/'in'
        inp.write_bytes(raw)
        start=time.monotonic()
        limit=65536 if build else 1048576
        reason=None
        with inp.open('rb') as data:
            p=subprocess.Popen(args,stdin=data,stdout=stdout,stderr=stderr,pass_fds=(filt.fileno(),),preexec_fn=enter)
            try:
                while p.poll() is None:
                    if stats(group/'cpu.stat')['usage_usec']>ms*1000 or time.monotonic()-start>ms/1000*2+1:
                        reason='TLE';break
                    if max(os.fstat(f.fileno()).st_size for f in (stdout,stderr))>limit:
                        reason='OLE';break
                    time.sleep(.005)
            finally:
                (group/'cgroup.kill').write_text('1')
                p.wait(timeout=3)
        peak=int((group/'memory.peak').read_text())//1024
        cpu=stats(group/'cpu.stat')['usage_usec']//1000
        oom=stats(group/'memory.events')['oom_kill']
        for _ in range(50):
            try: group.rmdir();break
            except OSError: time.sleep(.01)
        stdout.seek(0);stderr.seek(0)
        data=stdout.read(limit+1);err=stderr.read(limit+1)
        if err.startswith(b'bwrap:') and p.returncode and (build or 'verify' in sys.argv):raise RuntimeError('bwrap setup failed: '+err[:200].decode(errors='replace'))
        if oom:reason='MLE'
        elif cpu>ms:reason='TLE'
        elif max(len(data),len(err))>limit:reason='OLE'
        elif p.returncode and not reason:reason='RE'
        return {'exit':p.returncode,'v':reason or 'OK','ms':cpu,'kb':peak,'output':base64.b64encode(data).decode() if not reason else ''},err
if sys.argv[1]=='compile':
    files=json.load(open('/tmp/rapcher-files.json'))
    for k,v in files.items():
        require(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,80}\.(cpp|h|hpp)',k))
        (src/k).write_bytes(v.encode('utf8'))
    args=['/usr/bin/g++','-pipe','-static','-std=c++17','-O2','-fmax-errors=4','-fdiagnostics-color=never','-I/src']
    if (src/'contract.hpp').exists():args+=['-include','/src/contract.hpp']
    r,e=run(args+sorted('/src/'+k for k in files if k.endswith('.cpp'))+['-o','/out/answer'],True,b'',15000,960)
    if r['v']=='OK':
        require(stat.S_ISREG((out/'answer').lstat().st_mode))
        (out/'answer').chmod(0o555)
    print(json.dumps({'v':r['v'],'ms':r['ms'],'message':e[:2800].decode('utf8','replace')}))
elif sys.argv[1]=='test':
    raw=base64.b64decode(Path('/tmp/rapcher-stdin').read_bytes())
    r,err=run(['/answer'],False,raw,int(sys.argv[2]),int(sys.argv[3]))
    if 'verify' in sys.argv: r['diagnostic']=err[:250].decode('utf8','replace')
    print(json.dumps(r))
