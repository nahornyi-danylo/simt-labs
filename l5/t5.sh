#!/bin/bash

tshark -r lr5_v25.pcap -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e ip.src -e ip.dst -e tcp.dstport \
    | sort -u | awk '{print $1, $2}' | sort | uniq -c 
