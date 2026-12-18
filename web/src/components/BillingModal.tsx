"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import { ArrowLeft, Check, Clock, Copy, ExternalLink, Loader2, QrCode, X } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import { confirmUpiOrder, createUpiOrder, getUpiOrderStatus } from "@/lib/api";
import type {
  PackId,
  ScanPack,
  UpiConfirmResponse,
  UpiOrderResponse,
  UsageInfo,
} from "@/lib/types";

interface BillingModalProps {
  open: boolean;
  onClose: () => void;
  usage: UsageInfo | null;
  packs?: ScanPack[];
  onEnsureSession: () => Promise<boolean>;
  onSuccess: (res: UpiConfirmResponse) => void;
}

const DEFAULT_PACKS: ScanPack[] = [
  {
    pack_id: "pack_10",
    scans: 10,
    amount_inr: 1000,
    label: "10 extra scans",
    note: "INR 100 per scan",
  },
  {
    pack_id: "pack_50",
    scans: 50,
    amount_inr: 2000,
    label: "50 extra scans",
    note: "INR 40 per scan",
  },
];

function formatInr(amount: number): string {
  return `₹${amount.toLocaleString("en-IN")}`;
}

function formatCountdown(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export function BillingModal({
  open,
  onClose,
  usage,
  packs,
  onEnsureSession,
  onSuccess,
}: BillingModalProps) {
  const availablePacks = packs && packs.length > 0 ? packs : DEFAULT_PACKS;
  const [selectedPackId, setSelectedPackId] = useState<PackId>("pack_10");
  const [order, setOrder] = useState<UpiOrderResponse | null>(null);
  const [creating, setCreating] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [utr, setUtr] = useState("");
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState("");
  const [awaitingVerification, setAwaitingVerification] = useState(false);
  const [paidMessage, setPaidMessage] = useState("");
  const [secondsLeft, setSecondsLeft] = useState<number | null>(null);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const resetAndClose = useCallback(() => {
    setOrder(null);
    setUtr("");
    setError("");
    setAwaitingVerification(false);
    setPaidMessage("");
    setSecondsLeft(null);
    onClose();
  }, [onClose]);

  useEffect(() => {
    if (!open) return;
    function handleKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        resetAndClose();
      }
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, resetAndClose]);

  useEffect(() => {
    if (!open || !order?.upi_uri || !canvasRef.current) return;
    QRCode.toCanvas(canvasRef.current, order.upi_uri, {
      width: 196,
      margin: 2,
      color: {
        dark: "#000000",
        light: "#ffffff",
      },
    }).catch(() => {
      // QR canvas fallback handled by displaying UPI ID directly
    });
  }, [open, order]);

  // 15-minute expiry countdown timer
  useEffect(() => {
    if (!open || !order?.expires_at || paidMessage) return;
    const expMs = new Date(order.expires_at).getTime();
    if (!Number.isFinite(expMs)) return;

    function tick() {
      const remainingSec = Math.max(0, Math.floor((expMs - Date.now()) / 1000));
      setSecondsLeft(remainingSec);
    }
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [open, order?.expires_at, paidMessage]);

  // Auto-poll live settlement status while waiting for bank webhook / owner approval
  useEffect(() => {
    if (!open || !order || !awaitingVerification || paidMessage) return;
    let active = true;

    async function poll() {
      if (!order) return;
      try {
        const statusRes = await getUpiOrderStatus(order.order_id);
        if (!active) return;
        if (statusRes.status === "paid") {
          setAwaitingVerification(false);
          setPaidMessage(
            `Payment verified! Added +${statusRes.scans_added} scans (${statusRes.usage.scans_used}/${statusRes.usage.scans_limit} limit).`
          );
          onSuccess({
            status: "paid",
            order_id: statusRes.order_id,
            utr: statusRes.utr,
            scans_added: statusRes.scans_added,
            user: statusRes.user,
            usage: statusRes.usage,
          });
        } else if (statusRes.status === "rejected") {
          setAwaitingVerification(false);
          setError(
            statusRes.reject_reason ||
              "Submitted UTR did not match a settled bank credit. Double-check your 12-digit UTR and retry."
          );
        } else if (statusRes.status === "expired") {
          setAwaitingVerification(false);
          setError("This UPI payment order expired. Generate a fresh QR order.");
        }
      } catch {
        // Keep polling quietly on transient network blips
      }
    }

    const interval = window.setInterval(() => {
      void poll();
    }, 3000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [open, order, awaitingVerification, paidMessage, onSuccess]);

  if (!open) return null;

  const activePack =
    availablePacks.find((p) => p.pack_id === selectedPackId) ?? availablePacks[0];

  const isExpired = order !== null && secondsLeft === 0 && !awaitingVerification && !paidMessage;

  async function handleStartUpiPayment() {
    setError("");
    setPaidMessage("");
    setAwaitingVerification(false);
    setCreating(true);
    try {
      const ready = await onEnsureSession();
      if (!ready) {
        setError("Choose Continue as Guest or sign in first to buy scan credits.");
        return;
      }
      const created = await createUpiOrder(selectedPackId);
      setOrder(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not generate UPI payment order");
    } finally {
      setCreating(false);
    }
  }

  async function submitConfirmation(refUtr: string) {
    if (!order) return;
    setError("");
    if (order.mode === "live" && !/^\d{12}$/.test(refUtr)) {
      setError("Enter a valid 12-digit numeric UPI UTR / RRN (e.g. 412345678901).");
      return;
    }
    setConfirming(true);
    try {
      const confirmed = await confirmUpiOrder(order.order_id, refUtr);
      if (confirmed.status === "pending_review") {
        setAwaitingVerification(true);
      } else {
        setAwaitingVerification(false);
        setPaidMessage(
          `Payment verified! Added +${confirmed.scans_added} scans (${confirmed.usage.scans_used}/${confirmed.usage.scans_limit} limit).`
        );
      }
      onSuccess(confirmed);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Payment verification failed");
    } finally {
      setConfirming(false);
    }
  }

  async function handleConfirmSubmit(e: FormEvent) {
    e.preventDefault();
    await submitConfirmation(utr.trim());
  }

  async function handleCopyUpi() {
    if (!order) return;
    try {
      await navigator.clipboard.writeText(order.upi_id);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked in non-HTTPS contexts
    }
  }

  const remaining = usage ? Math.max(0, usage.scans_limit - usage.scans_used) : null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="billing-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) resetAndClose();
      }}
    >
      <FadeContent trigger="mount" duration={0.2} className="w-full max-w-lg">
        <div className="obsidian-card rounded-2xl p-6">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                <QrCode className="h-4 w-4 text-zinc-300" strokeWidth={1.5} />
                <span>Direct UPI · 0% gateway fee</span>
                {remaining !== null && (
                  <span className="text-zinc-500 tabular-nums">
                    · {remaining} scan{remaining === 1 ? "" : "s"} left
                  </span>
                )}
              </div>
              <h2
                id="billing-modal-title"
                className="text-xl font-medium tracking-[-0.02em] text-white"
              >
                Buy additional scans
              </h2>
              <p className="text-xs leading-5 text-zinc-400">
                Pay directly via UPI (0% gateway fee). Credits stack onto your balance and never expire.
              </p>
            </div>
            <button
              type="button"
              onClick={resetAndClose}
              aria-label="Close payment modal"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-white/10 text-zinc-400 transition-colors hover:border-white/20 hover:text-white"
            >
              <X className="h-4 w-4" strokeWidth={1.5} />
            </button>
          </div>

          {!order ? (
            <div className="mt-6 space-y-5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {availablePacks.map((pack) => {
                  const selected = pack.pack_id === selectedPackId;
                  return (
                    <button
                      key={pack.pack_id}
                      type="button"
                      onClick={() => {
                        setSelectedPackId(pack.pack_id);
                        setError("");
                      }}
                      className={`flex flex-col justify-between rounded-xl border p-4 text-left transition-colors ${
                        selected
                          ? "border-white/40 bg-[#151519]"
                          : "border-white/10 bg-[#070709] hover:border-white/25"
                      }`}
                    >
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="font-mono text-2xl font-medium text-white tabular-nums">
                          {formatInr(pack.amount_inr)}
                        </span>
                        {pack.pack_id === "pack_50" && (
                          <span className="text-[11px] font-medium text-[#10b981]">
                            Best value
                          </span>
                        )}
                      </div>
                      <div className="mt-3 space-y-0.5">
                        <div className="text-sm font-medium text-zinc-100 tabular-nums">
                          +{pack.scans} extra scans
                        </div>
                        <div className="text-xs text-zinc-500 tabular-nums">
                          {pack.note}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>

              {error && (
                <div className="rounded-lg border border-red-900/60 bg-red-950/20 px-3.5 py-2.5 text-xs text-red-300">
                  {error}
                </div>
              )}

              <button
                type="button"
                onClick={handleStartUpiPayment}
                disabled={creating}
                className="inline-flex h-11 w-full items-center justify-center gap-2 rounded-full bg-white px-5 text-sm font-medium text-black transition-colors hover:bg-zinc-200 disabled:opacity-50"
              >
                {creating && <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.5} />}
                <span>
                  {creating
                    ? "Creating UPI order..."
                    : `Generate UPI QR · ${formatInr(activePack.amount_inr)} (+${activePack.scans} scans)`}
                </span>
              </button>
            </div>
          ) : (
            <div className="mt-6 space-y-5">
              <div className="flex items-center justify-between border-b border-white/10 pb-3 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setOrder(null);
                    setError("");
                    setPaidMessage("");
                    setAwaitingVerification(false);
                    setSecondsLeft(null);
                  }}
                  className="inline-flex items-center gap-1.5 text-zinc-400 transition-colors hover:text-white"
                >
                  <ArrowLeft className="h-4 w-4" strokeWidth={1.5} />
                  <span>Change pack</span>
                </button>
                <div className="flex items-center gap-3 font-mono text-zinc-300 tabular-nums">
                  {secondsLeft !== null && !paidMessage && (
                    <span
                      className={`inline-flex items-center gap-1 ${
                        secondsLeft <= 60 ? "text-rose-400" : "text-zinc-400"
                      }`}
                    >
                      <Clock className="h-3.5 w-3.5" strokeWidth={1.5} />
                      <span>{isExpired ? "Expired" : formatCountdown(secondsLeft)}</span>
                    </span>
                  )}
                  <span>
                    {formatInr(order.amount_inr)} · +{order.scans_added} scans
                  </span>
                </div>
              </div>

              <div className="flex flex-col items-center gap-5 rounded-xl border border-white/10 bg-[#070709] p-4 sm:flex-row sm:items-start">
                <div className="shrink-0 overflow-hidden rounded-lg bg-white p-1.5">
                  <canvas ref={canvasRef} width={196} height={196} className="block h-44 w-44" />
                </div>

                <div className="min-w-0 flex-1 space-y-3 text-xs">
                  <div className="space-y-1">
                    <div className="text-zinc-500">Scan with GPay, PhonePe, Paytm or BHIM</div>
                    <div className="text-sm font-medium text-white">{order.payee_name}</div>
                  </div>

                  <div className="flex items-center justify-between gap-2 rounded-md border border-white/10 bg-[#0e0e12] px-3 py-2">
                    <span className="truncate font-mono text-zinc-200">{order.upi_id}</span>
                    <button
                      type="button"
                      onClick={handleCopyUpi}
                      className="inline-flex shrink-0 items-center gap-1 text-zinc-400 transition-colors hover:text-white"
                    >
                      {copied ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-[#10b981]" strokeWidth={1.5} />
                          <span className="text-[#10b981]">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center gap-3">
                    <a
                      href={order.upi_uri}
                      className="inline-flex h-8 items-center gap-1.5 rounded-md border border-white/15 bg-[#141418] px-3 text-xs font-medium text-white transition-colors hover:border-white/35"
                    >
                      <span>Open UPI app</span>
                      <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </a>
                  </div>

                  <div className="font-mono text-[11px] text-zinc-500 tabular-nums">
                    Order ref: {order.order_id}
                  </div>
                </div>
              </div>

              {paidMessage ? (
                <div className="space-y-3">
                  <div className="rounded-lg border border-emerald-900/60 bg-emerald-950/20 px-4 py-3 text-xs text-[#10b981]">
                    {paidMessage}
                  </div>
                  <button
                    type="button"
                    onClick={resetAndClose}
                    className="inline-flex h-10 w-full items-center justify-center rounded-full bg-white text-sm font-medium text-black transition-colors hover:bg-zinc-200"
                  >
                    Done
                  </button>
                </div>
              ) : awaitingVerification ? (
                <div className="space-y-3">
                  <div className="flex items-start gap-3 rounded-lg border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-200">
                    <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-amber-300" strokeWidth={1.75} />
                    <div className="space-y-1">
                      <div className="font-medium text-amber-100">
                        UTR recorded ({utr.trim()}) — verifying settlement
                      </div>
                      <p className="text-[11px] leading-4 text-amber-200/80">
                        Checking automatically every 3 seconds. Credits unlock immediately once the bank alert or owner verification confirms {formatInr(order.amount_inr)}.
                      </p>
                    </div>
                  </div>
                </div>
              ) : (
                <form onSubmit={handleConfirmSubmit} className="space-y-3">
                  <div className="space-y-1.5">
                    <label className="block text-xs text-zinc-400">
                      Enter 12-digit UPI UTR / Reference number after paying
                    </label>
                    <div className="flex flex-col gap-2 sm:flex-row">
                      <input
                        type="text"
                        value={utr}
                        onChange={(e) => setUtr(e.target.value)}
                        disabled={isExpired}
                        placeholder={
                          order.mode === "sandbox"
                            ? "12-digit UTR (or sandbox ref)"
                            : "e.g. 412345678901"
                        }
                        className="h-10 flex-1 rounded-lg border border-white/12 bg-[#070709] px-3 font-mono text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/35 focus:outline-none disabled:opacity-50"
                      />
                      <button
                        type="submit"
                        disabled={confirming || isExpired}
                        className="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 rounded-full bg-white px-5 text-xs font-medium text-black transition-colors hover:bg-zinc-200 disabled:opacity-50"
                      >
                        {confirming && <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.5} />}
                        <span>Submit UTR</span>
                      </button>
                    </div>
                  </div>

                  {order.mode === "sandbox" && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/10 bg-[#08080a] px-3.5 py-2.5 text-xs">
                      <span className="text-zinc-400">
                        Sandbox billing active — simulate an instant UPI payment.
                      </span>
                      <button
                        type="button"
                        disabled={confirming || isExpired}
                        onClick={() => submitConfirmation(`SANDBOX-${Date.now().toString().slice(-6)}`)}
                        className="font-medium text-white underline underline-offset-4 transition-colors hover:text-zinc-300 disabled:opacity-50"
                      >
                        Confirm test payment
                      </button>
                    </div>
                  )}

                  {error && (
                    <div className="rounded-lg border border-red-900/60 bg-red-950/20 px-3.5 py-2.5 text-xs text-red-300">
                      {error}
                    </div>
                  )}
                </form>
              )}
            </div>
          )}
        </div>
      </FadeContent>
    </div>
  );
}
