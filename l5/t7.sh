#!/bin/bash

echo ">During attack"
tshark -r lr5_v25.pcap \
    -Y 'http.response && ip.src==10.65.48.19 && ip.dst==10.65.48.0/24 && http.request_in > 6804 && http.request_in < 54245' \
    -T fields -e frame.number -e http.request_in \
    -e http.response.code -e http.time \
    | awk '{n++; time+=$4; codes[$3]++}
           END {
               print "Responses:",n;
               print "Avg time, ms:",1000*time/n;
               for (code in codes) print "Code:",code,"Count:",codes[code]
           }'

echo ">After attack"
tshark -r lr5_v25.pcap \
    -Y 'http.response && ip.src==10.65.48.19 && ip.dst==10.65.48.0/24 && http.request_in > 54245' \
    -T fields -e frame.number -e http.request_in \
    -e http.response.code -e http.time \
    | awk '{n++; time+=$4; codes[$3]++}
           END {
               print "Responses:",n;
               print "Avg time, ms:",1000*time/n;
               for (code in codes) print "Code:",code,"Count:",codes[code]
           }'

