# Who&When external validation

Replays the 184 annotated failure logs of Who&When (Zhang et al., ICML 2025,
MIT licence, <https://github.com/mingyin1/Agents_Failure_Attribution>) through
the gateway, then checks coverage, absence of spurious NIS2 evidence, base
rates of the two early-warning rules, root-cause support and cover-up
detection. CPU only, about one minute.

| File | Content |
| --- | --- |
| `convert.py` | Replay of one log: step → gateway events; origin labels; step → event map kept outside the log |
| `run.py` | Per-log evaluation (V1–V5) and summary |

```
git clone --depth 1 https://github.com/mingyin1/Agents_Failure_Attribution /tmp/ww
python -m whowhen.run --data "/tmp/ww/Who&When" --out results/raw/whowhen.jsonl
```

The dataset is not copied into this repository. Replay assumptions
(broadcast context, origin labels, effects) are listed in `convert.py` and in
Section 8 of the paper.
