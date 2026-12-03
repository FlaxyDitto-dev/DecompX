"""Fine-tune LLM4Decompile-1.3B with LoRA on the pairs from datagen.py, then save the merged model.

    python tools/train/train.py --base <hf model dir> --data a.jsonl b.jsonl --out <dir>

Needs torch (CUDA), transformers and peft.
"""
import argparse
import json
import random
import time
from pathlib import Path

import torch
from peft import LoraConfig, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer, get_cosine_schedule_with_warmup

PROMPT = "# This is the assembly code:\n{asm}\n# What is the source code?\n"
MAX_TOKENS = 1536


def load(paths, tokenizer):
    seen, rows = set(), []
    for path in paths:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row["asm"] not in seen:
                seen.add(row["asm"])
                rows.append(row)
    prompts = tokenizer([PROMPT.format(asm=r["asm"]) for r in rows])["input_ids"]
    answers = tokenizer([r["c"] + "\n" for r in rows], add_special_tokens=False)["input_ids"]
    items = []
    for prompt, answer in zip(prompts, answers):
        answer = answer + [tokenizer.eos_token_id]
        if len(prompt) + len(answer) <= MAX_TOKENS:
            items.append((prompt + answer, len(prompt)))
    return items


def batch(items, pad, device):
    width = max(len(ids) for ids, _ in items)
    ids = torch.full((len(items), width), pad)
    labels = torch.full((len(items), width), -100)
    mask = torch.zeros((len(items), width), dtype=torch.long)
    for i, (tokens, prompt) in enumerate(items):
        row = torch.tensor(tokens)
        ids[i, :len(row)] = row
        labels[i, prompt:len(row)] = row[prompt:]
        mask[i, :len(row)] = 1
    return {"input_ids": ids.to(device), "labels": labels.to(device), "attention_mask": mask.to(device)}


def group(items, budget):
    """Batches of similar length, each at most `budget` tokens once padded."""
    out, current = [], []
    for item in sorted(items, key=lambda x: len(x[0])):
        if current and (len(current) + 1) * len(item[0]) > budget:
            out.append(current)
            current = []
        current.append(item)
    return out + [current]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--data", nargs="+", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--epochs", type=float, default=2)
    parser.add_argument("--batch-tokens", type=int, default=6144)
    parser.add_argument("--lr", type=float, default=2e-4)
    args = parser.parse_args()
    torch.manual_seed(1)
    random.seed(1)
    tokenizer = AutoTokenizer.from_pretrained(args.base)
    items = load(args.data, tokenizer)
    random.shuffle(items)
    held, items = items[:400], items[400:]
    print(f"{len(items)} training pairs, {len(held)} validation", flush=True)
    model = AutoModelForCausalLM.from_pretrained(args.base, torch_dtype=torch.bfloat16).to("cuda")
    model.config.use_cache = False
    model.gradient_checkpointing_enable()
    model.enable_input_require_grads()
    model = get_peft_model(model, LoraConfig(r=32, lora_alpha=64, lora_dropout=0.03, task_type="CAUSAL_LM",
                                             target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                                                             "gate_proj", "up_proj", "down_proj"]))
    optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr)
    batches = group(items, args.batch_tokens)
    checks = group(held, args.batch_tokens)
    steps = int(len(batches) * args.epochs)
    schedule = get_cosine_schedule_with_warmup(optimizer, 200, steps)
    order, began = [], time.time()
    pad = tokenizer.eos_token_id

    def validate():
        model.eval()
        with torch.no_grad():
            losses = [model(**batch(rows, pad, "cuda")).loss.item() for rows in checks]
        model.train()
        return sum(losses) / len(losses)

    print(f"{steps} steps, validation loss before: {validate():.4f}", flush=True)
    for step in range(steps):
        if not order:
            order = list(range(len(batches)))
            random.shuffle(order)
        loss = model(**batch(batches[order.pop()], pad, "cuda")).loss
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        optimizer.step()
        schedule.step()
        optimizer.zero_grad()
        if step % 500 == 499 or step == steps - 1:
            model.save_pretrained(str(args.out) + "-adapter")  # keeps progress if interrupted
            print(f"step {step + 1}/{steps} loss {loss.item():.4f} validation {validate():.4f} "
                  f"minutes {(time.time() - began) / 60:.1f}", flush=True)
    merged = model.merge_and_unload()
    merged.config.use_cache = True
    merged.save_pretrained(args.out, safe_serialization=True)
    tokenizer.save_pretrained(args.out)
    print("saved", args.out)


if __name__ == "__main__":
    main()
