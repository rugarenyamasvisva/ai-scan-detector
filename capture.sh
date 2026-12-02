#!/bin/bash
name=$1; shift
sudo -v
sudo tcpdump -i ${IFACE:-lo} -n -s 96 -Z root -w data/$name.pcap tcp 2>/dev/null &
sleep 2
"$@"
sleep 2
sudo pkill -INT tcpdump
sleep 1
sudo chown $USER:$USER data/$name.pcap
echo "saved data/$name.pcap"
