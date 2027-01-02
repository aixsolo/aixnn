import { Check } from "lucide-react";
import flat from "../assets/illustrations/connect-flat.webp";
import cartoon from "../assets/illustrations/connect-cartoon.webp";
import isometric from "../assets/illustrations/connect-isometric.webp";
import sketch from "../assets/illustrations/connect-sketch.webp";
import { useI18n } from "../i18n";
import { STYLE_THEME_OPTIONS, useStyleTheme, setStyleTheme, type StyleTheme } from "../styleTheme";

const assets = { flat, cartoon, isometric, sketch };

export function Illustration({ variant, className = "" }: { variant?: StyleTheme; className?: string }) {
  const selected = useStyleTheme();
  const appearance = variant ?? selected;
  if (appearance === "business" || appearance === "linear") return null;
  return <img className={`connection-illustration ${className}`} src={assets[appearance]} alt="" aria-hidden="true" width={240} height={160} draggable={false} />;
}
export function ArtBanner({ title, description, compact = false }: { title: string; description: string; compact?: boolean }) {
  return <section className={`art-banner ${compact ? "compact-art" : ""}`}><div><span className="art-kicker">AIXNN</span><h2>{title}</h2><p>{description}</p></div><Illustration /></section>;
}
export function StyleThemePicker() {
  const { tr } = useI18n();
  const selected = useStyleTheme();
  return <section className="art-picker" aria-label={tr("风格主题", "Style theme")}><div className="section-heading"><h2>{tr("风格主题", "Style theme")}</h2><span>{tr("切换界面配色与样式", "Change UI colors and style")}</span></div><div className="art-options">
    {/* 复用 styleTheme.ts 集中定义的双语文案，确保弹窗与设置页按钮显示名称始终一致。 */}
    {STYLE_THEME_OPTIONS.map(({ value, zh, en }) => <button type="button" key={value} aria-pressed={selected === value} onClick={() => setStyleTheme(value)}>
      <div className={`theme-preview theme-preview-${value}`} aria-hidden="true"><i className="preview-sidebar"><b /><b /><b /></i><i className="preview-content"><b /><i><b /><b /></i><b /><b /></i></div>
      <span>{tr(zh, en)}<Check size={14} aria-hidden="true" className="theme-selected-mark" /></span>
    </button>)}
  </div></section>;
}
