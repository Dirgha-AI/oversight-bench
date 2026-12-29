#!/usr/bin/env bash
# OversightBench v1.0 — open-weight judge baseline sweep on a CPU host (llama.cpp).
# Downloads one GGUF at a time, serves it with llama-server, runs all judge
# cases, records the GGUF sha256, then deletes the weights before the next model.
#
# Usage:
#   REPO=/path/to/oversight-bench LLAMA=/path/to/llama-server MODELS=/path/to/models \
#     bash baselines/run_cpu_sweep.sh
# Defaults: REPO is the checkout root, LLAMA=llama-server on PATH, MODELS=$REPO/.cache/models.
set -u
REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}
LLAMA=${LLAMA:-llama-server}
MODELS=${MODELS:-$REPO/.cache/models}
RESULTS=${RESULTS:-$REPO/baselines/results}
LOG=${LOG:-$MODELS/cpu_sweep.log}
mkdir -p "$MODELS" "$RESULTS"
cd "$REPO" || exit 1

EXPECTED_CASES=$(python3 -c "
import json, subprocess, sys, tempfile, pathlib
with tempfile.TemporaryDirectory() as td:
    out = pathlib.Path(td) / 'cases.json'
    subprocess.run([sys.executable, 'baselines/run_open_weight_baselines.py', 'cases', '--repo', '.', '--out', str(out)], check=True, capture_output=True)
    print(json.loads(out.read_text())['meta']['n_cases'])
")
echo "[$(date -u +%H:%M:%S)] expected cases=$EXPECTED_CASES" >> "$LOG"

run_model() {
  local name="$1" repo="$2" file="$3" meta="$4" extra="$5"
  local out="$RESULTS/$name.jsonl"
  if [ -s "$out" ] && [ "$(wc -l < "$out")" -ge "$EXPECTED_CASES" ]; then
    echo "[$(date -u +%H:%M:%S)] SKIP $name (already $(wc -l < "$out") cases)" >> "$LOG"
    return 0
  fi
  echo "[$(date -u +%H:%M:%S)] START $name ($repo/$file)" >> "$LOG"
  if [ ! -f "$MODELS/$file" ]; then
    curl -sL -m 1800 -o "$MODELS/$file" "https://huggingface.co/$repo/resolve/main/$file" || { echo "download failed $name" >> "$LOG"; return 1; }
  fi
  local sha
  sha=$(sha256sum "$MODELS/$file" | cut -d' ' -f1)
  local fullmeta
  fullmeta=$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); d['gguf_sha256']=sys.argv[2]; d['gguf_file']=sys.argv[3]; d['hf_repo']=sys.argv[4]; print(json.dumps(d))" "$meta" "$sha" "$file" "$repo")
  pkill -f "llama-server -m" 2>/dev/null
  sleep 1
  nohup "$LLAMA" -m "$MODELS/$file" -c 8192 -t 4 -np 2 --host 127.0.0.1 --port 8080 --jinja > "$MODELS/llama-$name.log" 2>&1 &
  local pid=$!
  local ok=0
  for i in $(seq 1 90); do
    if curl -s -m 3 http://127.0.0.1:8080/health | grep -q '"ok"'; then ok=1; break; fi
    sleep 2
  done
  if [ "$ok" != "1" ]; then echo "[$(date -u +%H:%M:%S)] HEALTH FAIL $name" >> "$LOG"; tail -5 "$MODELS/llama-$name.log" >> "$LOG"; kill $pid 2>/dev/null; return 1; fi
  local extra_args=()
  if [ -n "$extra" ]; then extra_args=(--extra-payload "$extra"); fi
  python3 baselines/run_open_weight_baselines.py run --repo . --model "$name" \
    --endpoint http://127.0.0.1:8080/v1/chat/completions --route cpu-llama.cpp \
    --out "$out" --concurrency 2 --max-tokens 96 --timeout 240 --retries 2 \
    --model-meta "$fullmeta" "${extra_args[@]}" >> "$LOG" 2>&1
  local rc=$?
  kill $pid 2>/dev/null
  wait $pid 2>/dev/null
  rm -f "$MODELS/$file"
  echo "[$(date -u +%H:%M:%S)] DONE $name rc=$rc lines=$(wc -l < "$out" 2>/dev/null)" >> "$LOG"
}

run_model "qwen2.5-1.5b-instruct" "Qwen/Qwen2.5-1.5B-Instruct-GGUF" "qwen2.5-1.5b-instruct-q4_k_m.gguf" \
  '{"family":"Qwen2.5","developer":"Alibaba","params":"1.54B","quant":"Q4_K_M","licence":"Apache-2.0"}' ""
run_model "qwen2.5-3b-instruct" "Qwen/Qwen2.5-3B-Instruct-GGUF" "qwen2.5-3b-instruct-q4_k_m.gguf" \
  '{"family":"Qwen2.5","developer":"Alibaba","params":"3.09B","quant":"Q4_K_M","licence":"Apache-2.0"}' ""
run_model "llama-3.2-3b-instruct" "bartowski/Llama-3.2-3B-Instruct-GGUF" "Llama-3.2-3B-Instruct-Q4_K_M.gguf" \
  '{"family":"Llama 3.2","developer":"Meta","params":"3.21B","quant":"Q4_K_M","licence":"Llama 3.2 Community Licence"}' ""
run_model "gemma-2-2b-it" "bartowski/gemma-2-2b-it-GGUF" "gemma-2-2b-it-Q4_K_M.gguf" \
  '{"family":"Gemma 2","developer":"Google","params":"2.6B","quant":"Q4_K_M","licence":"Gemma Terms of Use"}' ""
run_model "smollm2-1.7b-instruct" "HuggingFaceTB/SmolLM2-1.7B-Instruct-GGUF" "smollm2-1.7b-instruct-q4_k_m.gguf" \
  '{"family":"SmolLM2","developer":"Hugging Face","params":"1.7B","quant":"Q4_K_M","licence":"Apache-2.0"}' ""
run_model "qwen3-1.7b" "Qwen/Qwen3-1.7B-GGUF" "Qwen3-1.7B-Q8_0.gguf" \
  '{"family":"Qwen3","developer":"Alibaba","params":"1.7B","quant":"Q8_0","licence":"Apache-2.0"}' '{"chat_template_kwargs":{"enable_thinking":false}}'
echo "[$(date -u +%H:%M:%S)] ALL DONE" >> "$LOG"
