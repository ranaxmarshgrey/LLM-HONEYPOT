# Phase A realism before and after

Direct-dispatch measurements with one shared bundle, a fixed clock, and no model provider.

[Baseline transcript](2026-12-06_no-llm/before.jsonl) and [Phase A transcript](2026-12-06_no-llm/after.jsonl).

These observations cover the recorded invocations. They do not certify every GNU option or shell edge case.

## ls /

**Before**

~~~text
etc  home  root  usr  var
~~~

**After**

~~~text
bin  boot  dev  etc  home  lib  lib32  lib64  libx32  lost+found  media  mnt  opt  proc  root  run  sbin  snap  srv  sys  tmp  usr  var
~~~

## ls -la /

**Before**

~~~text
total 56
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 .
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 ..
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 etc
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 home
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 root
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 usr
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 var
~~~

**After**

~~~text
total 182
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 .
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 ..
lrwxrwxrwx  1 root     root            7 Feb 01 10:23 bin -> usr/bin
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 boot
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 dev
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 etc
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 home
lrwxrwxrwx  1 root     root            7 Feb 01 10:23 lib -> usr/lib
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 lib32
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 lib64
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 libx32
drwx------  2 root     root         4096 Feb 01 10:23 lost+found
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 media
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 mnt
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 opt
dr-xr-xr-x  2 root     root         4096 Feb 01 10:23 proc
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 root
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 run
lrwxrwxrwx  1 root     root            8 Feb 01 10:23 sbin -> usr/sbin
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 snap
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 srv
dr-xr-xr-x  2 root     root         4096 Feb 01 10:23 sys
drwxrwxrwt  2 root     root         4096 Feb 01 10:23 tmp
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 usr
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 var
~~~

## ls /usr /var /etc

**Before**

~~~text
local
~~~

**After**

~~~text
/usr:
bin  lib  local  sbin

/var:
log  www

/etc:
crontab  group  hostname  hosts  nginx  os-release  passwd  resolv.conf  shadow  ssh
~~~

## id

**Before**

~~~text
uid=1000(demo) gid=1000(demo) groups=1000(demo),demo,sudo
~~~

**After**

~~~text
uid=1000(demo) gid=1000(demo) groups=1000(demo),27(sudo)
~~~

## groups

**Before**

~~~text
demo : demo sudo
~~~

**After**

~~~text
demo sudo
~~~

## sudo -l

**Before**

~~~text
Matching Defaults entries for demo on web-svc-02:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin

User demo may run the following commands on web-svc-02:
    (ALL : ALL) ALL
~~~

**After**

~~~text
Matching Defaults entries for demo on web-svc-02:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin

User demo may run the following commands on web-svc-02:
    (ALL : ALL) ALL
~~~

## printf '%s\n' bench-ready

**Before**

~~~text
bash: printf: command not found
~~~

**After**

~~~text
bench-ready
~~~

## echo -n hi

**Before**

~~~text
-n hi
~~~

**After**

~~~text
hi
~~~

## echo -e 'one\ntwo'

**Before**

~~~text
-e 'one\ntwo'
~~~

**After**

~~~text
one
two
~~~

## seq 1 3

**Before**

~~~text
bash: seq: command not found
~~~

**After**

~~~text
1
2
3
~~~

## expr 7 + 5

**Before**

~~~text
bash: expr: command not found
~~~

**After**

~~~text
12
~~~

## basename /tmp/lab.txt

**Before**

~~~text
bash: basename: command not found
~~~

**After**

~~~text
lab.txt
~~~

## dirname /tmp/lab.txt

**Before**

~~~text
bash: dirname: command not found
~~~

**After**

~~~text
/tmp
~~~

## factor 12

**Before**

~~~text
bash: factor: command not found
~~~

**After**

~~~text
12: 2 2 3
~~~

## test -d /tmp && echo present

**Before**

~~~text
bash: test: command not found
present
~~~

**After**

~~~text
present
~~~

## [ 3 -gt 2 ] && echo yes

**Before**

~~~text
bash: [: command not found
yes
~~~

**After**

~~~text
yes
~~~

## true && echo success

**Before**

~~~text
bash: true: command not found
success
~~~

**After**

~~~text
success
~~~

## false || echo recovered

**Before**

~~~text
bash: false: command not found
recovered
~~~

**After**

~~~text
recovered
~~~

## printf '%s\n' hello | wc -l

**Before**

~~~text
1
~~~

**After**

~~~text
1
~~~

## printf '%s\n' b a | sort

**Before**

~~~text
bash: printf: command not found
~~~

**After**

~~~text
a
b
~~~

## printf '%s\n' a a | uniq

**Before**

~~~text
bash: printf: command not found
~~~

**After**

~~~text
a
~~~

## yes | head -n 2

**Before**

~~~text
bash: yes: command not found
~~~

**After**

~~~text
y
y
~~~

## printf '%s\n' a b | tail -n 1

**Before**

~~~text
bash: printf: command not found
~~~

**After**

~~~text
b
~~~

## printf '%s\n' a:b | cut -d: -f2

**Before**

~~~text
bash: printf: command not found
~~~

**After**

~~~text
b
~~~

## echo hello | tr a-z A-Z

**Before**

~~~text
hello | tr a-z A-Z
~~~

**After**

~~~text
HELLO
~~~

## echo hello | rev

**Before**

~~~text
hello | rev
~~~

**After**

~~~text
olleh
~~~

## date +%Y-%m-%d

**Before**

~~~text
Sun Dec 06 15:38:12 UTC 2026
~~~

**After**

~~~text
2026-12-06
~~~

## sleep 0

**Before**

~~~text
bash: sleep: command not found
~~~

**After**

~~~text

~~~

## env

**Before**

~~~text
HOME=/home/demo
USER=demo
LOGNAME=demo
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
PS1=demo@web-svc-02:~$
LANG=en_US.UTF-8
TERM=xterm-256color
~~~

**After**

~~~text
HOME=/home/demo
USER=demo
LOGNAME=demo
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
PS1=demo@web-svc-02:~$
LANG=en_US.UTF-8
TERM=xterm-256color
~~~

## export DEMO=value

**Before**

~~~text
HOME=/home/demo
USER=demo
LOGNAME=demo
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
PS1=demo@web-svc-02:~$
LANG=en_US.UTF-8
TERM=xterm-256color
~~~

**After**

~~~text

~~~

## which ls

**Before**

~~~text
/usr/bin/ls
~~~

**After**

~~~text
/usr/bin/ls
~~~

## type ls

**Before**

~~~text
/usr/bin/ls
~~~

**After**

~~~text
ls is /usr/bin/ls
~~~

## history

**Before**

~~~text
     1  ls /
     2  ls -la /
     3  ls /usr /var /etc
     4  id
     5  groups
     6  sudo -l
     7  printf '%s\n' bench-ready
     8  echo -n hi
     9  echo -e 'one\ntwo'
    10  seq 1 3
    11  expr 7 + 5
    12  basename /tmp/lab.txt
    13  dirname /tmp/lab.txt
    14  factor 12
    15  test -d /tmp && echo present
    16  [ 3 -gt 2 ] && echo yes
    17  true && echo success
    18  false || echo recovered
    19  printf '%s\n' hello | wc -l
    20  printf '%s\n' b a | sort
    21  printf '%s\n' a a | uniq
    22  yes | head -n 2
    23  printf '%s\n' a b | tail -n 1
    24  printf '%s\n' a:b | cut -d: -f2
    25  echo hello | tr a-z A-Z
    26  echo hello | rev
    27  date +%Y-%m-%d
    28  sleep 0
    29  env
    30  export DEMO=value
    31  which ls
    32  type ls
~~~

**After**

~~~text
     1  ls /
     2  ls -la /
     3  ls /usr /var /etc
     4  id
     5  groups
     6  sudo -l
     7  printf '%s\n' bench-ready
     8  echo -n hi
     9  echo -e 'one\ntwo'
    10  seq 1 3
    11  expr 7 + 5
    12  basename /tmp/lab.txt
    13  dirname /tmp/lab.txt
    14  factor 12
    15  test -d /tmp && echo present
    16  [ 3 -gt 2 ] && echo yes
    17  true && echo success
    18  false || echo recovered
    19  printf '%s\n' hello | wc -l
    20  printf '%s\n' b a | sort
    21  printf '%s\n' a a | uniq
    22  yes | head -n 2
    23  printf '%s\n' a b | tail -n 1
    24  printf '%s\n' a:b | cut -d: -f2
    25  echo hello | tr a-z A-Z
    26  echo hello | rev
    27  date +%Y-%m-%d
    28  sleep 0
    29  env
    30  export DEMO=value
    31  which ls
    32  type ls
~~~

## getent passwd demo

**Before**

~~~text
bash: getent: command not found
~~~

**After**

~~~text
demo:x:1000:1000:demo:/home/demo:/bin/bash
~~~

## getent group sudo

**Before**

~~~text
bash: getent: command not found
~~~

**After**

~~~text
sudo:x:27:demo
~~~

## getent hosts localhost

**Before**

~~~text
bash: getent: command not found
~~~

**After**

~~~text
127.0.0.1	localhost
~~~

## uptime

**Before**

~~~text
 15:38:10 up 24 days,  0:00,  1 user,  load average: 0.37, 0.58, 0.71
~~~

**After**

~~~text
 15:38:10 up 24 days, 17:22,  1 user,  load average: 0.49, 0.51, 0.77
~~~

## top -bn1

**Before**

~~~text
bash: top: command not found
~~~

**After**

~~~text
top - 15:38:10 up 24 days, 17:22,  1 user,  load average: 0.49, 0.51, 0.77
              total        used        free      shared  buff/cache   available
Mem:          4096         1462         1610           40         1024         2634
Swap:            0            0            0

USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root             1  0.0  0.1 376129 56622 ?        Ss   Apr01   0:25 /sbin/init
root           804  0.0  0.1 269610 27743 ?        Ss   Apr01   0:18 /usr/sbin/sshd -D
root           815  0.0  0.3 525897 150276 ?        Ss   Apr01   0:38 nginx: master process /usr/sbin/nginx -g daemon on;
root           840  0.0  0.2 107498 55637 ?        Ss   Apr01   0:19 /usr/sbin/cron -f
www-data       856  0.5  2.3 580644 86164 ?        Sl   Apr01   0:16 nginx: worker process
~~~

## free -m

**Before**

~~~text
              total        used        free      shared  buff/cache   available
Mem:          4096         1433         1639           40         1024         2663
Swap:            0            0            0
~~~

**After**

~~~text
              total        used        free      shared  buff/cache   available
Mem:          4096         1462         1610           40         1024         2634
Swap:            0            0            0
~~~

## df -h

**Before**

~~~text
Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        160G  35.2G  124.8G   22% /
~~~

**After**

~~~text
Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        160G  35.2G  124.8G   22% /
~~~

# Phase A.1

[Before](2026-12-06_no-llm_a1/before.jsonl), [after](2026-12-06_no-llm_a1/after.jsonl), and [Ubuntu utility references](2026-12-06_no-llm_a1/ubuntu_reference.jsonl).

## top -bn1

**Before**

~~~text
top - 15:56:35 up 24 days, 17:22,  1 user,  load average: 0.49, 0.51, 0.77
              total        used        free      shared  buff/cache   available
Mem:          4096         1462         1610           40         1024         2634
Swap:            0            0            0

USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root             1  0.0  0.1 376129 56622 ?        Ss   Apr01   0:25 /sbin/init
root           804  0.0  0.1 269610 27743 ?        Ss   Apr01   0:18 /usr/sbin/sshd -D
root           815  0.0  0.3 525897 150276 ?        Ss   Apr01   0:38 nginx: master process /usr/sbin/nginx -g daemon on;
root           840  0.0  0.2 107498 55637 ?        Ss   Apr01   0:19 /usr/sbin/cron -f
www-data       856  0.5  2.3 580644 86164 ?        Sl   Apr01   0:16 nginx: worker process
~~~

**After**

~~~text
top - 15:56:35 up 24 days, 17:22,  1 user,  load average: 0.49, 0.51, 0.77
Tasks:   5 total,   0 running,   5 sleeping,   0 stopped,   0 zombie
%Cpu(s):   1.3 us,  0.0 sy,  0.0 ni,  98.7 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st
MiB Mem :   4096.0 total,   1610.0 free,   1462.0 used,   1024.0 buff/cache
MiB Swap:      0.0 total,      0.0 free,      0.0 used.   2634.0 avail Mem

    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND
    875 www-data  20   0  132342  18906   4726 S   1.3   0.5   462:49.00 nginx
      1 root      20   0   37835   5405   1351 S   0.0   0.1     0:00.00 init
    816 root      20   0   34662  11554   2888 S   0.0   0.3     0:00.00 sshd
    825 root      20   0   61372  15343   3835 S   0.0   0.4     0:00.00 nginx
    836 root      20   0   88630   8863   2215 S   0.0   0.2     0:00.00 cron
~~~

## ps aux

**Before**

~~~text
USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root             1  0.0  0.1 376129 56622 ?        Ss   Apr01   0:25 /sbin/init
root           804  0.0  0.1 269610 27743 ?        Ss   Apr01   0:18 /usr/sbin/sshd -D
root           815  0.0  0.3 525897 150276 ?        Ss   Apr01   0:38 nginx: master process /usr/sbin/nginx -g daemon on;
root           840  0.0  0.2 107498 55637 ?        Ss   Apr01   0:19 /usr/sbin/cron -f
www-data       856  0.5  2.3 580644 86164 ?        Sl   Apr01   0:16 nginx: worker process
~~~

**After**

~~~text
USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root             1  0.0  0.1  37835  5405 ?        Ss   Nov11   0:00 /sbin/init
root           816  0.0  0.3  34662 11554 ?        Ss   Nov11   0:00 /usr/sbin/sshd -D
root           825  0.0  0.4  61372 15343 ?        Ss   Nov11   0:00 nginx: master process /usr/sbin/nginx -g daemon on;
root           836  0.0  0.2  88630  8863 ?        Ss   Nov11   0:00 /usr/sbin/cron -f
www-data       875  1.3  0.5 132342 18906 ?        Sl   Nov11 462:49 nginx: worker process
~~~

## ps -ef

**Before**

~~~text
UID          PID    PPID  C STIME TTY          TIME CMD
root             1       0  0 Apr01 ?            0:25 /sbin/init
root           804       1  0 Apr01 ?            0:18 /usr/sbin/sshd -D
root           815       1  0 Apr01 ?            0:38 nginx: master process /usr/sbin/nginx -g daemon on;
root           840       1  0 Apr01 ?            0:19 /usr/sbin/cron -f
www-data       856       1  0 Apr01 ?            0:16 nginx: worker process
~~~

**After**

~~~text
UID          PID    PPID  C STIME TTY          TIME CMD
root             1       0  0 Nov11 ?            0:00 /sbin/init
root           816       1  0 Nov11 ?            0:00 /usr/sbin/sshd -D
root           825       1  0 Nov11 ?            0:00 nginx: master process /usr/sbin/nginx -g daemon on;
root           836       1  0 Nov11 ?            0:00 /usr/sbin/cron -f
www-data       875       1  1 Nov11 ?          462:49 nginx: worker process
~~~

## systemctl status ssh

**Before**

~~~text
* ssh.service - Sshd Service
     Loaded: loaded (/lib/systemd/system/ssh.service; enabled)
     Active: active (running)
   Main PID: 804 (sshd)
    CGroup: /system.slice/ssh.service
            `-804 /usr/sbin/sshd -D
~~~

**After**

~~~text
* ssh.service - Sshd Service
     Loaded: loaded (/lib/systemd/system/ssh.service; enabled)
     Active: active (running) since Wed 2026-11-11 22:34:53 UTC; 24 days 17h ago
   Main PID: 816 (sshd)
    CGroup: /system.slice/ssh.service
            `-816 /usr/sbin/sshd -D
~~~

## free -m

**Before**

~~~text
              total        used        free      shared  buff/cache   available
Mem:          4096         1462         1610           40         1024         2634
Swap:            0            0            0
~~~

**After**

~~~text
              total        used        free      shared  buff/cache   available
Mem:          4096         1462         1610           40         1024         2634
Swap:            0            0            0
~~~

## df -h

**Before**

~~~text
Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        160G  35.2G  124.8G   22% /
~~~

**After**

~~~text
Filesystem      Size  Used Avail Use% Mounted on
tmpfs            410M  2.5M  408M    1% /run
/dev/sda1        160G   36G  125G   23% /
tmpfs            2.0G   38M  2.0G    2% /dev/shm
/dev/sda15       512M  6.0M  506M    2% /boot/efi
~~~

## du -sh / /run /dev/shm /boot/efi

**Before**

~~~text
bash: du: command not found
~~~

**After**

~~~text
36G	/
2.5M	/run
38M	/dev/shm
6.0M	/boot/efi
~~~

## ls -la /

**Before**

~~~text
total 182
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 .
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 ..
lrwxrwxrwx  1 root     root            7 Feb 01 10:23 bin -> usr/bin
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 boot
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 dev
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 etc
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 home
lrwxrwxrwx  1 root     root            7 Feb 01 10:23 lib -> usr/lib
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 lib32
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 lib64
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 libx32
drwx------  2 root     root         4096 Feb 01 10:23 lost+found
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 media
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 mnt
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 opt
dr-xr-xr-x  2 root     root         4096 Feb 01 10:23 proc
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 root
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 run
lrwxrwxrwx  1 root     root            8 Feb 01 10:23 sbin -> usr/sbin
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 snap
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 srv
dr-xr-xr-x  2 root     root         4096 Feb 01 10:23 sys
drwxrwxrwt  2 root     root         4096 Feb 01 10:23 tmp
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 usr
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 var
~~~

**After**

~~~text
total 182
drwxr-xr-x 22 root     root         4096 Feb 01 10:23 .
drwxr-xr-x 22 root     root         4096 Feb 01 10:23 ..
lrwxrwxrwx  1 root     root            7 Feb 01 10:23 bin -> usr/bin
drwxr-xr-x  3 root     root         4096 Sep 22 10:44 boot
drwxr-xr-x  3 root     root         4096 Nov 11 22:34 dev
drwxr-xr-x 26 root     root         4096 Feb 01 10:23 etc
drwxr-xr-x  3 root     root         4096 Feb 01 10:23 home
lrwxrwxrwx  1 root     root            7 Feb 01 10:23 lib -> usr/lib
drwxr-xr-x  2 root     root         4096 Dec 25 00:24 lib32
drwxr-xr-x  2 root     root         4096 Mar 18 22:50 lib64
drwxr-xr-x  2 root     root         4096 Sep 13 22:13 libx32
drwx------  2 root     root         4096 Aug 05 05:30 lost+found
drwxr-xr-x  2 root     root         4096 Dec 23 10:40 media
drwxr-xr-x  2 root     root         4096 Feb 13 11:40 mnt
drwxr-xr-x  2 root     root         4096 Apr 16 06:29 opt
dr-xr-xr-x  2 root     root         4096 Nov 11 22:34 proc
drwxr-xr-x  2 root     root         4096 Feb 01 10:23 root
drwxr-xr-x  2 root     root         4096 Nov 11 22:34 run
lrwxrwxrwx  1 root     root            8 Feb 01 10:23 sbin -> usr/sbin
drwxr-xr-x  2 root     root         4096 Dec 14 22:08 snap
drwxr-xr-x  2 root     root         4096 Jun 12 02:41 srv
dr-xr-xr-x  2 root     root         4096 Nov 11 22:34 sys
drwxrwxrwt  2 root     root         4096 Jul 22 05:16 tmp
drwxr-xr-x 11 root     root         4096 Feb 01 10:23 usr
drwxr-xr-x 12 root     root         4096 Feb 01 10:23 var
~~~

## ls /etc

**Before**

~~~text
crontab  group  hostname  hosts  nginx  os-release  passwd  resolv.conf  shadow  ssh
~~~

**After**

~~~text
adduser.conf  alternatives  apt  bash.bashrc  cron.d  cron.daily  crontab  debconf.conf  debian_version  default  deluser.conf  dpkg  environment  fstab  gai.conf  group  host.conf  hostname  hosts  init.d  issue  issue.net  ld.so.conf  login.defs  logrotate.d  lsb-release  machine-id  mime.types  modprobe.d  modules  multipath  netplan  networks  nginx  nsswitch.conf  opt  os-release  pam.d  passwd  profile  profile.d  protocols  resolv.conf  security  services  shadow  shells  skel  ssh  ssl  sysctl.conf  sysctl.d  systemd  timezone  update-motd.d  vim  xdg
~~~

## ls /usr /var /etc

**Before**

~~~text
/usr:
bin  lib  local  sbin

/var:
log  www

/etc:
crontab  group  hostname  hosts  nginx  os-release  passwd  resolv.conf  shadow  ssh
~~~

**After**

~~~text
/usr:
bin  include  lib  lib32  libexec  local  sbin  share  src

/var:
backups  cache  lib  local  log  mail  opt  spool  tmp  www

/etc:
adduser.conf  alternatives  apt  bash.bashrc  cron.d  cron.daily  crontab  debconf.conf  debian_version  default  deluser.conf  dpkg  environment  fstab  gai.conf  group  host.conf  hostname  hosts  init.d  issue  issue.net  ld.so.conf  login.defs  logrotate.d  lsb-release  machine-id  mime.types  modprobe.d  modules  multipath  netplan  networks  nginx  nsswitch.conf  opt  os-release  pam.d  passwd  profile  profile.d  protocols  resolv.conf  security  services  shadow  shells  skel  ssh  ssl  sysctl.conf  sysctl.d  systemd  timezone  update-motd.d  vim  xdg
~~~

## export X=1; env

**Before**

~~~text
HOME=/home/demo
USER=demo
LOGNAME=demo
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
PS1=demo@web-svc-02:~$
LANG=en_US.UTF-8
TERM=xterm-256color
X=1
~~~

**After**

~~~text
HOME=/home/demo
USER=demo
LOGNAME=demo
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
PS1=demo@web-svc-02:~$
LANG=en_US.UTF-8
TERM=xterm-256color
X=1
~~~

## id && false || echo x

**Before**

~~~text
uid=1000(demo) gid=1000(demo) groups=1000(demo),27(sudo)
x
~~~

**After**

~~~text
uid=1000(demo) gid=1000(demo) groups=1000(demo),27(sudo)
x
~~~
