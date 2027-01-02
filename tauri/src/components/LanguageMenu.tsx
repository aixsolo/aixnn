import { useEffect, useRef, useState } from "react";
import { Languages } from "lucide-react";
import { useI18n } from "../i18n";

export function LanguageMenu() {
  const { tr, languagePreference, setLanguagePreference } = useI18n();
  const [open, setOpen] = useState(false);
  const [focused, setFocused] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const items = useRef<(HTMLButtonElement | null)[]>([]);
  const choices = ["system", "zh", "en"] as const;
  const close = (restore: boolean) => { setOpen(false); if (restore) trigger.current?.focus(); };
  useEffect(() => {
    if (!open) return;
    items.current[focused]?.focus();
  }, [open, focused]);
  useEffect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => { if (!root.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open]);
  const show = (index: number) => { setFocused(index); setOpen(true); };
  return <div className="titlebar-preference" ref={root}>
    <button ref={trigger} className="titlebar-preference-trigger" type="button" aria-label={tr("切换语言", "Change language")} title={tr("语言", "Language")} aria-expanded={open} aria-haspopup="menu" onClick={() => open ? close(true) : show(choices.indexOf(languagePreference))} onKeyDown={event => {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); show(event.key === "ArrowDown" ? 0 : choices.length - 1); }
    }}><Languages size={15} /><small>{languagePreference === "system" ? tr("自动", "Auto") : languagePreference === "zh" ? "中" : "EN"}</small></button>
    {open && <div className="titlebar-preference-menu" role="menu" aria-label={tr("语言", "Language")} onKeyDown={event => {
      if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); close(true); }
      // Return to the stable trigger before native Tab traversal removes the menu.
      else if (event.key === "Tab") close(true);
      else if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
        event.preventDefault(); setFocused(event.key === "Home" ? 0 : event.key === "End" ? choices.length - 1 : (focused + (event.key === "ArrowDown" ? 1 : -1) + choices.length) % choices.length);
      }
    }}>{choices.map((choice, index) => <button ref={element => { items.current[index] = element; }} key={choice} type="button" role="menuitemradio" tabIndex={focused === index ? 0 : -1} aria-checked={languagePreference === choice} onClick={() => { setLanguagePreference(choice); close(true); }}>{choice === "system" ? tr("跟随系统", "System") : choice === "zh" ? tr("中文", "Chinese") : tr("英语", "English")}</button>)}</div>}
  </div>;
}
