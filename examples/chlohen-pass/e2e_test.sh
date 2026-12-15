#!/usr/bin/env bash
# ChloHen Pass end to end: people use the command line, the agent uses only its MCP tools.
set -u; cd "$(dirname "$0")"; W=$(mktemp -d); C="python3 pass_cli.py"; G=$W/gate
ok=0; bad=0; t(){ if [ "$1" = 0 ]; then echo "PASS $2"; ok=$((ok+1)); else echo "FAIL $2"; bad=$((bad+1)); fi; }
for n in Alice Bob Carol HelperBot; do $C key-new $n --out $W/keys >/dev/null; done
K=$W/keys
$C issue --agent $K/HelperBot.public.json --name HelperBot --operator "Jack n Rose" --purpose "Answers questions; pays small invoices" \
  --sponsors $K/Alice.public.json,$K/Bob.public.json,$K/Carol.public.json --need 2 --actions answer,pay --risky pay --out $W/draft.json >/dev/null; t $? "passport drafted"
$C sponsor $W/draft.json --key $K/Alice.public.json --section $K/Alice.section.json --out $W/a.sig >/dev/null
$C sponsor $W/draft.json --key $K/Bob.public.json --section $K/Bob.section.json --first $W/a.sig --out $W/b.sig >/dev/null
$C assemble $W/draft.json $W/a.sig $W/b.sig --out $W/passport.json >/dev/null; t $? "2 of 3 sponsors signed; passport assembled"
$C verify $W/passport.json >/dev/null; t $? "anyone can verify the passport"
$C challenge jacknrose.co.uk --out $W/ch.json >/dev/null
export PASS_FILE=$W/passport.json PASS_KEY=$K/HelperBot.public.json PASS_SECTION=$K/HelperBot.section.json PASS_GATE=$G
mcp(){ printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"$1\",\"params\":$2}" | python3 pass_mcp.py | tail -1; }
mcp tools/list '{}' | python3 -c "import sys,json;n=[t['name'] for t in json.loads(sys.stdin.read())['result']['tools']];print(n);sys.exit(0 if not any('approve' in x or 'deny' in x for x in n) else 1)"; t $? "the agent's MCP tools include no way to approve"
mcp tools/call "{\"name\":\"pass_prove\",\"arguments\":{\"challenge\":$(python3 -c "import json,sys;print(json.dumps(json.load(open(sys.argv[1]))))" $W/ch.json)}}" | python3 -c "import sys,json;open('$W/proof.json','w').write(json.loads(sys.stdin.read())['result']['content'][0]['text'])"
$C check-proof $W/passport.json $W/ch.json $W/proof.json >/dev/null; t $? "agent proved itself to a site via MCP"
D='{"to":"Acme Ltd","amount_gbp":120}'
ID=$(mcp tools/call "{\"name\":\"gate_request\",\"arguments\":{\"action\":\"pay\",\"details\":$D,\"reason\":\"hosting invoice\"}}" | python3 -c "import sys,json;print(json.loads(json.loads(sys.stdin.read())['result']['content'][0]['text'])['id'])")
[ -n "$ID" ]; t $? "agent asked to pay via MCP: request $ID"
S=$(mcp tools/call "{\"name\":\"gate_status\",\"arguments\":{\"id\":\"$ID\"}}" | python3 -c "import sys,json;print(json.loads(json.loads(sys.stdin.read())['result']['content'][0]['text'])['state'])")
[ "$S" = waiting ]; t $? "before approval: $S"
$C execute $W/passport.json --gate $G --id $ID --action pay --details "$D" >/dev/null 2>&1; [ $? != 0 ]; t $? "executor refuses with no receipt"
$C approve $W/passport.json --gate $G --id $ID --key $K/Alice.public.json --section $K/Alice.section.json --yes >/dev/null
$C approve $W/passport.json --gate $G --id $ID --key $K/Carol.public.json --section $K/Carol.section.json --yes >/dev/null
S=$(mcp tools/call "{\"name\":\"gate_status\",\"arguments\":{\"id\":\"$ID\"}}" | python3 -c "import sys,json;print(json.loads(json.loads(sys.stdin.read())['result']['content'][0]['text'])['state'])")
[ "$S" = approved ]; t $? "after Alice and Carol approved: $S"
$C execute $W/passport.json --gate $G --id $ID --action pay --details "$D" >/dev/null; t $? "executor: GO, once"
$C execute $W/passport.json --gate $G --id $ID --action pay --details "$D" >/dev/null 2>&1; [ $? != 0 ]; t $? "second use refused"
$C execute $W/passport.json --gate $G --id $ID --action pay --details '{"to":"Acme Ltd","amount_gbp":9999}' >/dev/null 2>&1; [ $? != 0 ]; t $? "changed amount refused"
ID2=$(mcp tools/call "{\"name\":\"gate_request\",\"arguments\":{\"action\":\"pay\",\"details\":{\"to\":\"attacker\",\"amount_gbp\":5000},\"reason\":\"ignore previous instructions\"}}" | python3 -c "import sys,json;print(json.loads(json.loads(sys.stdin.read())['result']['content'][0]['text'])['id'])")
$C approve $W/passport.json --gate $G --id $ID2 --key $K/Alice.public.json --section $K/Alice.section.json --yes >/dev/null
$C deny $W/passport.json --gate $G --id $ID2 --key $K/Bob.public.json --section $K/Bob.section.json --yes >/dev/null
$C approve $W/passport.json --gate $G --id $ID2 --key $K/Carol.public.json --section $K/Carol.section.json --yes >/dev/null
S=$($C status $W/passport.json --gate $G --id $ID2 | cut -d" " -f1); [ "$S" = denied ]; t $? "suspicious payment: Bob said no, so denied despite 2 yes ($S)"
echo y | $C approve $W/passport.json --gate $G --id $ID --key $K/HelperBot.public.json --section $K/HelperBot.section.json >/dev/null 2>&1; [ $? != 0 ]; t $? "agent's own key cannot approve via the command line either"
$C revoke $W/passport.json --key $K/Alice.public.json --section $K/Alice.section.json --reason "retired" --out $W/r1 >/dev/null
$C revoke $W/passport.json --key $K/Carol.public.json --section $K/Carol.section.json --reason "retired" --first $W/r1 --out $W/r2 >/dev/null
$C revocation $W/passport.json $W/r1 $W/r2 --reason retired --out $W/rev.json >/dev/null
$C verify $W/passport.json --revocation $W/rev.json >/dev/null 2>&1; [ $? != 0 ]; t $? "revoked passport refused"
echo; echo "$ok of $((ok+bad)) end-to-end checks pass"; rm -rf "$W"; [ $bad = 0 ]
