#!/bin/sh
# busybox udhcpc script for the VM bench clients (lives in the repo: /run is noexec).
case "$1" in bound|renew)
  ip addr flush dev "$interface"; ip addr add "$ip/$subnet" dev "$interface"
  [ -n "$router" ] && ip route replace default via "${router%% *}"
  [ -n "$ntpsrv" ] && echo "$ntpsrv" > "/tmp/ntpsrv.$interface.$(ip netns identify)";;
esac
