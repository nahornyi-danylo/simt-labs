#!/bin/bash

tshark -r lr5_v25.pcap -Y 'frame.time_relative > 337 && frame.time_relative < 382 && http.request' -T fields -e ip.src -e ip.dst \
    | sort | uniq -c | sort -nr

tshark -r lr5_v25.pcap -q -z io,stat,1,"http.request && ip.dst==10.65.48.19 && !(ip.src==10.65.48.0/24)"

tshark -r lr5_v25.pcap -Y 'http.response && ip.src==10.65.48.19 && !(ip.dst==10.65.48.0/24)' -T fields -e http.response.code \
    | sort | uniq -c
