#!/bin/bash

summary() {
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
}

for run in et-default et-any; do
    echo ">>> $run"
    jq -r 'select(.event_type=="alert") | .alert.signature' "$run/eve.json" \
        | sort | uniq -c
    
    echo "> summary"
    summary "$run/eve.json"
done

