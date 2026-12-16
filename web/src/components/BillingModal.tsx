"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import QRCode from "qrcode";
import { ArrowLeft, Check, Copy, ExternalLink, Loader2, QrCode, X } from "lucide-react";
import FadeContent from "@/components/FadeContent";
import { confirmUpiOrder, createUpiOrder } from "@/lib/api";
import type { PackId, ScanPack, UpiConfirmResponse, UpiOrderResponse, UsageInfo } from "@/lib/types";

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
  const [successNote, setSuccessNote] = useState("");

  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (!open) return;
    function handleKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setOrder(null);
        setUtr("");
        setError("");
        setSuccessNote("");
        onClose();
      }
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, onClose]);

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

  if (!open) return null;

  const activePack =
    availablePacks.find((p) => p.pack_id === selectedPackId) ?? availablePacks[0];

  function handleClose() {
    setOrder(null);
    setUtr("");
    setError("");
    setSuccessNote("");
    onClose();
  }

  async function handleStartUpiPayment() {
    setError("");
    setSuccessNote("");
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
    setConfirming(true);
    try {
      const confirmed = await confirmUpiOrder(order.order_id, refUtr);
      if (confirmed.status === "pending_review") {
        setSuccessNote(
          confirmed.message ||
            "UTR recorded for verification. Credits unlock after payment settlement is confirmed."
        );
      } else {
        setSuccessNote(
          `Payment verified. Added +${confirmed.scans_added} scans (${confirmed.usage.scans_used}/${confirmed.usage.scans_limit} limit).`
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
        if (e.target === e.currentTarget) handleClose();
      }}
    >
      <FadeContent trigger="mount" duration={0.2} className="w-full max-w-lg">
        <div className="rounded-xl border border-white/10 bg-[#0a0a0c] p-6">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <QrCode className="h-4 w-4 text-zinc-300" strokeWidth={1.5} />
                <span>UPI scan top-up</span>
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
                Top up credits via UPI. Credits stack onto your current guest or account balance and never expire.
              </p>
            </div>
            <button
              type="button"
              onClick={handleClose}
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
                      className={`flex flex-col justify-between rounded-lg border p-4 text-left transition-colors ${
                        selected
                          ? "border-white bg-[#141417]"
                          : "border-white/10 bg-black hover:border-white/25"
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
                    : `Pay ${formatInr(activePack.amount_inr)} via UPI (+${activePack.scans} scans)`}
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
                    setSuccessNote("");
                  }}
                  className="inline-flex items-center gap-1.5 text-zinc-400 transition-colors hover:text-white"
                >
                  <ArrowLeft className="h-4 w-4" strokeWidth={1.5} />
                  <span>Change pack</span>
                </button>
                <span className="font-mono text-zinc-300 tabular-nums">
                  {formatInr(order.amount_inr)} · +{order.scans_added} scans
                </span>
              </div>

              <div className="flex flex-col items-center gap-5 rounded-lg border border-white/10 bg-black p-4 sm:flex-row sm:items-start">
                <div className="shrink-0 overflow-hidden rounded-lg bg-white p-1.5">
                  <canvas ref={canvasRef} width={196} height={196} className="block h-44 w-44" />
                </div>

                <div className="min-w-0 flex-1 space-y-3 text-xs">
                  <div className="space-y-1">
                    <div className="text-zinc-500">Pay with any UPI app</div>
                    <div className="text-sm font-medium text-white">{order.payee_name}</div>
                  </div>

                  <div className="flex items-center justify-between gap-2 rounded-md border border-white/10 bg-[#0a0a0c] px-3 py-2">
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
                      className="inline-flex h-8 items-center gap-1.5 rounded-md border border-white/15 bg-[#141417] px-3 text-xs font-medium text-white transition-colors hover:border-white/30"
                    >
                      <span>Open UPI app</span>
                      <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </a>
                    {order.razorpay_url && (
                      <a
                        href={order.razorpay_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex h-8 items-center gap-1.5 rounded-md bg-white px-3 text-xs font-medium text-black transition-colors hover:bg-zinc-200"
                      >
                        <span>Razorpay checkout</span>
                        <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </a>
                    )}
                  </div>

                  <div className="font-mono text-[11px] text-zinc-500 tabular-nums">
                    Order ref: {order.order_id}
                  </div>
                </div>
              </div>

              {successNote ? (
                <div className="space-y-3">
                  <div className="rounded-lg border border-emerald-900/60 bg-emerald-950/20 px-4 py-3 text-xs text-[#10b981]">
                    {successNote}
                  </div>
                  <button
                    type="button"
                    onClick={handleClose}
                    className="inline-flex h-10 w-full items-center justify-center rounded-full bg-white text-sm font-medium text-black transition-colors hover:bg-zinc-200"
                  >
                    Done
                  </button>
                </div>
              ) : (
                <form onSubmit={handleConfirmSubmit} className="space-y-3">
                  <div className="space-y-1.5">
                    <label className="block text-xs text-zinc-400">
                      Enter UPI transaction reference (UTR) after paying
                    </label>
                    <div className="flex flex-col gap-2 sm:flex-row">
                      <input
                        type="text"
                        value={utr}
                        onChange={(e) => setUtr(e.target.value)}
                        placeholder={
                          order.mode === "sandbox"
                            ? "12-digit UTR (optional in sandbox)"
                            : "12-digit UPI UTR / Reference number"
                        }
                        className="h-10 flex-1 rounded-lg border border-white/10 bg-black px-3 font-mono text-xs text-zinc-100 placeholder-zinc-500 focus:border-white/25 focus:outline-none"
                      />
                      <button
                        type="submit"
                        disabled={confirming}
                        className="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 rounded-full bg-white px-5 text-xs font-medium text-black transition-colors hover:bg-zinc-200 disabled:opacity-50"
                      >
                        {confirming && <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.5} />}
                        <span>Verify payment</span>
                      </button>
                    </div>
                  </div>

                  {order.mode === "sandbox" && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/10 bg-[#141417] px-3.5 py-2.5 text-xs">
                      <span className="text-zinc-400">
                        Sandbox billing active — simulate an instant UPI payment.
                      </span>
                      <button
                        type="button"
                        disabled={confirming}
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
