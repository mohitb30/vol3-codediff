#!/bin/sh
# Build the guest's initramfs inside a Debian root (needs gcc, cpio, busybox).
set -e; O=/tmp/ir; rm -rf $O; mkdir -p $O/bin $O/lib $O/lib64 $O/proc $O/sys $O/dev $O/root
gcc -O1 -fPIC -shared -o $O/lib/libdemo.so demo.c; gcc -O1 -fPIC -shared -o $O/lib/libhook.so hook.c
gcc -O1 -fPIC -shared -o $O/lib/libwatch.so watch.c
gcc -O1 -w -o $O/bin/victim victim.c -L$O/lib -ldemo -lhook -lwatch -Wl,-z,lazy -Wl,-z,norelro; gcc -O1 -o $O/bin/bpfup bpfup.c; gcc -O1 -o $O/bin/poke poke.c
cp /lib/x86_64-linux-gnu/libc.so.6 $O/lib/; cp /lib64/ld-linux-x86-64.so.2 $O/lib64/; cp /usr/bin/busybox $O/bin/
for s in login send; do printf '0x%s' $(nm -D $O/lib/libwatch.so | awk -v n=watch_$s '$3==n{print $1}' | sed 's/^0*//') > $O/off.$s; done
cp init $O/init; chmod +x $O/init; (cd $O; find . | cpio -o -H newc --quiet | gzip -1) > /tmp/initramfs.gz; ls -la /tmp/initramfs.gz; cat $O/off.*
