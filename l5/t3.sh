#!/bin/bash

echo ">>>Requests"
tshark -r lr5_v25.pcap -Y 'frame.time_relative < 80 && http.request && ip.dst == 10.65.48.19' | awk 'NF {n++} END {print "N Requests:",n}'
echo ">>>Responses"
tshark -r lr5_v25.pcap -Y 'frame.time_relative < 80 && http.response && ip.src == 10.65.48.19' -T fields -e http.time | awk 'NF {s+=$1; n++} END {print "N Responses:",n; print "Avg time, ms:",s*1000/n}'
echo "Response codes: (count code)"
tshark -r lr5_v25.pcap -Y 'frame.time_relative < 80 && http.response && ip.src == 10.65.48.19' -T fields -e http.response.code | sort | uniq -c
echo ">>>New TCP connections"
tshark -r lr5_v25.pcap -q -z io,stat,80,"frame.time_relative < 80 && tcp.flags.syn==1 && tcp.flags.ack==0"
