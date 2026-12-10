#!/bin/bash

jq -r -s '
    map(select(.event_type=="alert"))
    | group_by(.alert.signature_id)[]
    | [.[0].alert.signature_id,
        .[0].alert.signature,
        length,
        (map(.src_ip) | unique | join(", ")),
        (map(.dest_ip) | unique | join(", ")),
        (map(.timestamp) | min),
        (map(.timestamp) | max)]
    | @tsv
' "$1"
