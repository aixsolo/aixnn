import { useEffect, useId, useRef, useState } from "react";
import { Activity, ChevronRight, CircleAlert, X } from "lucide-react";
import type { Audit } from "../types";
import { useI18n } from "../i18n";

/* 支持可选 closeLabel 以便为特定业务弹窗（如设备信息详情）提供无障碍关闭标签；
   正文包裹在 .modal-body 内独立滚动，保证 .modal-title 与右上角关闭按钮始终固定在顶部。 */
export function ModalShell({ title, icon, close, closeLabel, children, wide, className = "", closeDisabled = false }: { title: string; icon: React.ReactNode; close: () => void; closeLabel?: string; children: React.ReactNode; wide?: boolean; className?: string; closeDisabled?: boolean }) {
  const { tr } = useI18n();
  const titleId = useId();
  const panel = useRef<HTMLElement | null>(null);
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const current = panel.current;
    const selectors = 'button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex="0"]';
    (current?.querySelector<HTMLElement>('[autofocus]') ?? current?.querySelector<HTMLElement>(selectors) ?? current)?.focus();
    const onKey = (event: globalThis.KeyboardEvent) => {
      const dialogs = document.querySelectorAll('[role="dialog"]');
      if (dialogs[dialogs.length - 1] !== current) return;
      if (event.key === "Escape") { event.preventDefault(); closeRef.current(); }
      if (event.key !== "Tab" || !current) return;
      const focusable = [...current.querySelectorAll<HTMLElement>(selectors)].filter(element => element.getClientRects().length > 0);
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first) { event.preventDefault(); current.focus(); }
      else if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("keydown", onKey); if (previous?.isConnected) previous.focus(); };
  }, []);
  return <div className="modal-backdrop" role="presentation"><section ref={panel} tabIndex={-1} className={`modal ${wide ? "profile-modal" : ""} ${className}`} role="dialog" aria-modal="true" aria-labelledby={titleId}><div className="modal-title">{icon}<h2 id={titleId}>{title}</h2><button type="button" disabled={closeDisabled} onClick={close} aria-label={closeLabel ?? tr("关闭", "Close")}><X size={17} /></button></div><div className="modal-body">{children}</div></section></div>;
}

/* 可点击展开的轻量浮层（Popover），用于收纳版本详情、低频操作或辅助信息，避免长期占用主视图高度。 */
export function Popover({
  triggerId,
  triggerLabel,
  triggerIcon,
  triggerClassName = "outline ui-popover-trigger",
  align = "left",
  title,
  children,
}: {
  triggerId?: string;
  triggerLabel: string;
  triggerIcon?: React.ReactNode;
  triggerClassName?: string;
  align?: "left" | "right";
  title?: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLSpanElement | null>(null);
  const panelId = useId();
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) setOpen(false);
    };
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setOpen(false);
        rootRef.current?.querySelector("button")?.focus();
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);
  return (
    <span ref={rootRef} className="ui-popover">
      <button
        id={triggerId}
        type="button"
        className={triggerClassName}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        onClick={() => setOpen(current => !current)}
      >
        {triggerIcon}
        <span>{triggerLabel}</span>
      </button>
      {open && (
        <div
          id={panelId}
          role="dialog"
          aria-label={title ?? triggerLabel}
          className={`ui-popover-panel${align === "right" ? " is-right" : ""}`}
        >
          {title && <div className="ui-popover-title">{title}</div>}
          <div className="ui-popover-content">{children}</div>
        </div>
      )}
    </span>
  );
}

/* 通用右侧滑出抽屉（Drawer）：顶部标题与关闭按钮固定不随内容滚动，适用于承载低频配置或复杂表单。 */
export function Drawer({
  open,
  title,
  icon,
  close,
  closeDisabled = false,
  closeLabel,
  children,
}: {
  open: boolean;
  title: string;
  icon?: React.ReactNode;
  close: () => void;
  closeDisabled?: boolean;
  closeLabel?: string;
  children: React.ReactNode;
}) {
  const { tr } = useI18n();
  const titleId = useId();
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape" && !closeDisabled) {
        event.preventDefault();
        event.stopPropagation();
        closeRef.current();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open, closeDisabled]);
  if (!open) return null;
  return (
    <div
      className="drawer-backdrop"
      role="presentation"
      onClick={event => {
        if (event.target === event.currentTarget && !closeDisabled) close();
      }}
    >
      <section className="drawer-panel" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <header className="drawer-header">
          <div className="drawer-title">
            {icon}
            <h2 id={titleId}>{title}</h2>
          </div>
          <button
            type="button"
            className="drawer-close"
            disabled={closeDisabled}
            onClick={close}
            aria-label={closeLabel ?? tr("关闭", "Close")}
          >
            <X size={16} />
          </button>
        </header>
        <div className="drawer-body">{children}</div>
      </section>
    </div>
  );
}
export function StatusMini({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) { return <section className="mini-card"><span>{icon}</span><p>{label}</p><strong>{value}</strong></section> }
/* 支持将设置项说明文案收敛进 tooltip 悬停提示，避免设置页副标题多行折行占用空间。 */
export function SettingRow({ icon, title, detail, tooltip, action, onAction }: { icon: React.ReactNode; title: string; detail?: string; tooltip?: string; action?: string; onAction?: () => void }) { return <div className="setting-row"><span>{icon}</span><div><div className="setting-label-with-tip"><strong>{title}</strong>{tooltip && <HelpTip text={tooltip} />}</div>{detail && <small>{detail}</small>}</div>{action && <button className="text-button" onClick={onAction}>{action}<ChevronRight size={15} /></button>}</div> }
function formatAuditDetail(detail: unknown): string {
  if (typeof detail === "string") return detail.slice(0, 240);
  if (detail === null || detail === undefined) return "";
  try {
    return JSON.stringify(detail).slice(0, 240);
  } catch {
    return "metadata unavailable";
  }
}
export function AuditRow({ event }: { event: Audit }) { const { tr, effectiveLanguage, localizeMessage } = useI18n(); const time = event.occurred_at ?? event.at; return <div className="audit-row"><Activity size={15} /><div><strong>{localizeMessage(event.kind)}</strong><small>{formatAuditDetail(event.detail) === "metadata unavailable" ? tr("元数据不可用", "Metadata unavailable") : formatAuditDetail(event.detail)}</small></div><time>{time ? new Date(time).toLocaleTimeString(effectiveLanguage === "zh" ? "zh-CN" : "en-US", { hour: "2-digit", minute: "2-digit" }) : ""}</time></div> }
export function Empty({ icon, text }: { icon: React.ReactNode; text: string }) { return <div className="empty-inline">{icon}<span>{text}</span></div> }

export function HelpTip({ text }: { text: string }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const { tr } = useI18n();
  // Touch browsers synthesize mouseleave after a tap. Only real mouse
  // pointers should dismiss hover help. A second tap closes a pinned hint.
  const dismissOnTap = useRef(false);
  return <span className="help-tip"
    onPointerEnter={event => { if (event.pointerType === "mouse") setOpen(true); }}
    onPointerLeave={event => { if (event.pointerType === "mouse") setOpen(false); }}>
    <button type="button" className="help-trigger" aria-label={tr("查看说明", "View information")}
      aria-describedby={open ? id : undefined} aria-expanded={open}
      onPointerDown={event => { dismissOnTap.current = event.pointerType === "touch" && open; }}
      onFocus={() => setOpen(true)} onBlur={() => setOpen(false)}
      onClick={event => {
        event.currentTarget.focus({ preventScroll: true });
        setOpen(!dismissOnTap.current);
        dismissOnTap.current = false;
      }}
      onKeyDown={event => { if (event.key === "Escape") { event.stopPropagation(); setOpen(false); } }}>
      <CircleAlert size={15} />
    </button>
    {open && <span id={id} role="tooltip" className="help-content">{text}</span>}
  </span>;
}
