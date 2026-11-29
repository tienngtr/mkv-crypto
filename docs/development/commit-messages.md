# Commit messages

- Use an imperative subject of up to 72 characters.
- For changes that need context, add a blank line and a body wrapped at
  72 columns. Explain why the change is needed and note relevant tradeoffs
  and verification. Keep literal commands, URLs, and Git trailers intact if
  they need a longer line.
- Keep each commit focused. A subject alone is enough for a small change
  when the reason is clear from the subject.

```text
Speed up AVX2 GCM packet processing

Inline the cached CTR kernel to remove per-word calls and repeated
table loads. Offer a fast-reject build for workloads with forged
packets.

Check reference vectors and benchmark 1,400-byte packets on Ryzen.
```
