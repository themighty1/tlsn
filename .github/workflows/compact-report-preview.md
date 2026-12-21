<!-- compact-report-preview -->
## Performance Regression Report (preview · synthetic data)

`dec35d51a` → `f6055b6f4` · same-runner A/B · deltas: **Native (WASM)**

| Config | MPC TLS 1.2 | Proxy TLS 1.2 | MPC TLS 1.3 | Proxy TLS 1.3 |
|---|---:|---:|---:|---:|
| cable | ✅ +0.2% (-0.1%) | ✅ -1.0% (+0.5%) | ✅ +0.8% (-3.7%) | 🟡 +6.4% (-1.5%) |
| fiber | ✅ -0.1% (-0.7%) | ✅ -1.9% (+0.1%) | 🟡 +7.1% (-8.5%) | 🟡 +1.5% (-8.5%) |
| mobile_5g | ✅ +0.3% (-0.7%) | ✅ -1.1% (+0.5%) | ✅ +1.2% (-4.6%) | ✅ +0.8% (-3.0%) |

**Configs:**
- `cable` — 20 Mbps, 20 ms, 1KB↑ 2KB↓
- `fiber` — 100 Mbps, 15 ms, 1KB↑ 2KB↓
- `mobile_5g` — 30 Mbps, 30 ms, 1KB↑ 2KB↓

✅ within noise · 🟢 faster · 🟡 watch · 🟠 attention · ⚪ missing

<details>
<summary>Details (all configs)</summary>

| Config | Mode | TLS | Target | Baseline (median [min–max]) | Comparison (median [min–max]) | Change | Upload Δ | Download Δ | Breakdown |
|---|---|---:|---|---:|---:|---:|---:|---:|---|
| cable | MPC | 1.2 | Native | 1.34s [1.34s–1.34s] | 1.34s [1.34s–1.34s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.34s → 1.34s; online: 0.28s → 0.28s |
| cable | MPC | 1.2 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| cable | MPC | 1.3 | Native | 1.34s [1.34s–1.34s] | 1.34s [1.34s–1.34s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.34s → 1.34s; online: 0.28s → 0.28s |
| cable | MPC | 1.3 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| cable | PROXY | 1.2 | Native | 1.34s [1.34s–1.34s] | 1.34s [1.34s–1.34s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.34s → 1.34s; online: 0.28s → 0.28s |
| cable | PROXY | 1.2 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| cable | PROXY | 1.3 | Native | 1.34s [1.34s–1.34s] | 1.34s [1.34s–1.34s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.34s → 1.34s; online: 0.28s → 0.28s |
| cable | PROXY | 1.3 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| fiber | MPC | 1.2 | Native | 0.89s [0.89s–0.89s] | 0.89s [0.89s–0.89s] | +7.1% | +28 B (+0.0%) | 0 B | preprocess: 0.89s → 0.89s; online: 0.28s → 0.28s |
| fiber | MPC | 1.2 | WASM | 1.50s [1.50s–1.50s] | 1.38s [1.38s–1.38s] | -8.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| fiber | MPC | 1.3 | Native | 0.89s [0.89s–0.89s] | 0.89s [0.89s–0.89s] | +7.1% | +28 B (+0.0%) | 0 B | preprocess: 0.89s → 0.89s; online: 0.28s → 0.28s |
| fiber | MPC | 1.3 | WASM | 1.50s [1.50s–1.50s] | 1.38s [1.38s–1.38s] | -8.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| fiber | PROXY | 1.2 | Native | 0.89s [0.89s–0.89s] | 0.89s [0.89s–0.89s] | +7.1% | +28 B (+0.0%) | 0 B | preprocess: 0.89s → 0.89s; online: 0.28s → 0.28s |
| fiber | PROXY | 1.2 | WASM | 1.50s [1.50s–1.50s] | 1.38s [1.38s–1.38s] | -8.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| fiber | PROXY | 1.3 | Native | 0.89s [0.89s–0.89s] | 0.89s [0.89s–0.89s] | +7.1% | +28 B (+0.0%) | 0 B | preprocess: 0.89s → 0.89s; online: 0.28s → 0.28s |
| fiber | PROXY | 1.3 | WASM | 1.50s [1.50s–1.50s] | 1.38s [1.38s–1.38s] | -8.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| mobile_5g | MPC | 1.2 | Native | 1.33s [1.33s–1.33s] | 1.33s [1.33s–1.33s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.33s → 1.33s; online: 0.30s → 0.30s |
| mobile_5g | MPC | 1.2 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| mobile_5g | MPC | 1.3 | Native | 1.33s [1.33s–1.33s] | 1.33s [1.33s–1.33s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.33s → 1.33s; online: 0.30s → 0.30s |
| mobile_5g | MPC | 1.3 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| mobile_5g | PROXY | 1.2 | Native | 1.33s [1.33s–1.33s] | 1.33s [1.33s–1.33s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.33s → 1.33s; online: 0.30s → 0.30s |
| mobile_5g | PROXY | 1.2 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |
| mobile_5g | PROXY | 1.3 | Native | 1.33s [1.33s–1.33s] | 1.33s [1.33s–1.33s] | +0.2% | +28 B (+0.0%) | 0 B | preprocess: 1.33s → 1.33s; online: 0.30s → 0.30s |
| mobile_5g | PROXY | 1.3 | WASM | 1.88s [1.88s–1.88s] | 1.85s [1.85s–1.85s] | -1.5% | 0 B | 0 B | preprocess: 0.82s → 0.82s; online: 0.43s → 0.43s |

</details>
