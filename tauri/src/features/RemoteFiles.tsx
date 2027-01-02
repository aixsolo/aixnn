import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import { ArrowLeft, CheckSquare, ChevronDown, ChevronUp, ClipboardCopy, Download, File as FileIcon, FilePlus, Folder, FolderOpen, FolderPlus, FolderTree, HardDrive, Info, Monitor, Pause, Play, RefreshCw, ScrollText, Square, Trash2, Upload, X, Pencil } from "lucide-react";
import { tr, localizeError, useI18n } from "../i18n";
import { hasDroppedDirectoryEntry, hasExternalFileDrag, readDroppedItems } from "./droppedFiles";
import "./RemoteFiles.css";

const ROOT = "/srv/aixnn";
const CHUNK = 64 * 1024;
const MAX_FILE = 2 * 1024 * 1024 * 1024;
const MAX_BATCH_FOLDERS = 100;
const MAX_BATCH_DEPTH = 16;
const RESERVED_WINDOWS_NAMES = new Set([
  "CON", "CONIN$", "CONOUT$", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);
export const FILE_DRAG_MIME = "application/x-aixnn-file-transfer";
export type RemoteFileEntry = { name: string; path: string; is_dir: boolean; size: number; modified_ms: number | null };
export type FileProgress = { task_id: string; path: string; direction: "upload" | "download"; offset: number; total_bytes: number; completed: boolean };
export type DeviceFileAction =
  | { op: "list" | "copy_list" | "mkdir" | "begin_download"; path: string }
  | { op: "rename"; path: string; destination: string }
  | { op: "delete"; path: string; confirmed: boolean }
  | { op: "begin_upload"; path: string; total_bytes: number }
  | { op: "upload_chunk"; task_id: string; offset: number; bytes: number[] }
  | { op: "download_chunk"; task_id: string; offset: number }
  | { op: "status" | "finish" | "cancel"; task_id: string };
type Response = { request_id: string; entries: RemoteFileEntry[]; task: FileProgress | null; bytes?: number[] | null; saved_path: string | null; error: string | null };
type Invoke = <T>(command: string, args?: Record<string, unknown>) => Promise<T>;
type Side = "local" | "remote";
type Workspace = { id: string; label: string; path: string };
type Destination = { workspaceId: string; path: string; uniqueName?: boolean };
type Transfer = { id: string; openAfterDownload?: boolean; directory?: boolean; name: string; file?: File; source?: RemoteFileEntry; localSourceTask?: FileProgress; workspaceId?: string; destination: string; direction: "upload" | "download"; task: FileProgress | null; stop: "pause" | "cancel" | null; state: "queued" | "running" | "paused" | "failed" | "completed" | "cancelled"; saved?: string; error?: string; closeWorkspace?: string; cancelPending?: Promise<void> };
type Pane = { path: string; entries: RemoteFileEntry[]; loading: boolean; selected: string[] };
type Editor = { kind: "mkdir" | "batch_mkdir" | "mkfile" | "rename" | "delete"; side: Side; workspaceId?: string; parent: string; entry?: RemoteFileEntry; entries?: RemoteFileEntry[] };
const emptyPane = (): Pane => ({ path: ROOT, entries: [], loading: false, selected: [] });

/** 对齐服务端 valid_name 校验单段文件/文件夹名称，避免含保留字、尾随空格/点或危险字符的输入进入 RPC。 */
export function isValidFileName(value: string): boolean {
  if (!value || value.length > 255 || value === "." || value === "..") return false;
  if (value.startsWith(".aixnn-") || value.endsWith(".") || value.endsWith(" ")) return false;
  if (/[\x00-\x1f/\\:<>\"|?*]/.test(value)) return false;
  const stem = value.split(".")[0].trimEnd().toUpperCase();
  return !RESERVED_WINDOWS_NAMES.has(stem);
}

/** 解析批量建目录输入（支持换行、逗号、分号及嵌套路径如 docs/api），按父目录优先顺序去重展开。 */
export function parseBatchFolderPaths(input: string): { paths: string[]; invalid: string[]; error?: string } {
  const rawTokens = input
    .split(/[\r\n,;，；]+/)
    .map(token => token.trim().replace(/^\/+|\/+$/g, ""))
    .filter(Boolean);
  if (rawTokens.length === 0) return { paths: [], invalid: [] };
  const ordered: string[] = [];
  const seen = new Set<string>();
  const invalid: string[] = [];
  for (const token of rawTokens) {
    if (token.includes("\\")) {
      invalid.push(token);
      continue;
    }
    const parts = token.split("/").filter(Boolean);
    if (parts.length === 0 || parts.length > MAX_BATCH_DEPTH || parts.some(part => !isValidFileName(part))) {
      invalid.push(token);
      continue;
    }
    let current = "";
    for (const part of parts) {
      current = current ? `${current}/${part}` : part;
      if (!seen.has(current)) {
        seen.add(current);
        ordered.push(current);
        if (ordered.length > MAX_BATCH_FOLDERS) {
          return {
            paths: [],
            invalid,
            error: tr(`单次最多批量创建 ${MAX_BATCH_FOLDERS} 个目录`, `Up to ${MAX_BATCH_FOLDERS} folders per batch`),
          };
        }
      }
    }
  }
  return { paths: ordered, invalid };
}
export function formatFileSize(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 ** 2) return `${(size / 1024).toFixed(1)} KiB`;
  if (size < 1024 ** 3) return `${(size / 1024 ** 2).toFixed(1)} MiB`;
  return `${(size / 1024 ** 3).toFixed(2)} GiB`;
}

export function transferStateLabel(state: Transfer["state"]): string {
  return ({ queued: tr("等待中", "Queued"), running: tr("传输中", "Transferring"), paused: tr("已暂停", "Paused"), failed: tr("已中断", "Interrupted"), completed: tr("已完成", "Completed"), cancelled: tr("已取消", "Cancelled") })[state];
}

/** The parent keys this view by CTUN session. Native workspaces scope local paths. */
export function RemoteFiles({ ctunId, deviceId = ctunId, invoke, enabled = true, onNotice }: { ctunId: string; deviceId?: string; invoke: Invoke; enabled?: boolean; onNotice?: (message: string) => void }) {
  useI18n();
  const [panes, setPanes] = useState<Record<Side, Pane>>({ local: emptyPane(), remote: emptyPane() });
  const paneRef = useRef(panes); paneRef.current = panes;
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  const workspaceRef = useRef<Workspace | null>(null);
  const [choosing, setChoosing] = useState(false);
  const choosingRef = useRef(false);
  const [contextMenu, setContextMenu] = useState<{ side: Side; entry?: RemoteFileEntry; x: number; y: number } | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuTrigger = useRef<HTMLElement | null>(null);
  const locationKey = (side: Side) => `aixnn.files.home.v1.${side === "local" ? "local" : deviceId}`;
  const rememberedPath = (side: Side) => {
    try { const path = localStorage.getItem(locationKey(side)); return path && (path === ROOT || path.startsWith(ROOT + "/")) ? path : ROOT; } catch { return ROOT; }
  };
  useEffect(() => {
    if (!contextMenu || typeof window === "undefined") return;
    menuRef.current?.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
    const dismiss = (event: Event) => { if (!(event.target instanceof Node) || !menuRef.current?.contains(event.target)) setContextMenu(null); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") { setContextMenu(null); menuTrigger.current?.focus(); } };
    window.addEventListener("pointerdown", dismiss); window.addEventListener("keydown", escape); window.addEventListener("resize", dismiss); window.addEventListener("scroll", dismiss, true);
    return () => { window.removeEventListener("pointerdown", dismiss); window.removeEventListener("keydown", escape); window.removeEventListener("resize", dismiss); window.removeEventListener("scroll", dismiss, true); };
  }, [contextMenu]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [operationLog, setOperationLog] = useState<{ id: string; time: string; message: string; failed: boolean }[]>([]);
  const loggedTransfers = useRef(new Map<string, string>());
  const onNoticeRef = useRef(onNotice); onNoticeRef.current = onNotice;
  const record = (message: string, failed = false, publish = true) => {
    if (!alive.current) return;
    setOperationLog(previous => [...previous.slice(-199), { id: crypto.randomUUID(), time: new Date().toLocaleTimeString(), message, failed }]);
    if (publish) onNoticeRef.current?.(message);
  };
  const notify = (message: string) => { setNotice(message); record(message); };
  useEffect(() => { if (error) record(error, true); }, [error]);
  const [editor, setEditor] = useState<Editor | null>(null);
  const [name, setName] = useState("");
  const [mutating, setMutating] = useState(false);
  const [queueView, setQueueView] = useState<Transfer[]>([]);
  const queue = useRef<Transfer[]>([]);
  const queuePaused = useRef(false);
  const draining = useRef(false);
  const planning = useRef(false);
  const planningCancelled = useRef(false);
  const [preparing, setPreparing] = useState(false);
  const [transferView, setTransferView] = useState<Transfer | null>(null);
  const [queueExpanded, setQueueExpanded] = useState(false);
  // 支持通过顶部拖拽条向上拉高传输区域高度，双击恢复自适应默认高度。
  const [queueHeight, setQueueHeight] = useState<number | null>(null);
  const queueSectionRef = useRef<HTMLElement>(null);
  const stopQueueResizeRef = useRef<(() => void) | null>(null);
  const previousQueueLen = useRef(0);
  useEffect(() => {
    if (queueView.length > 0 && previousQueueLen.current === 0) setQueueExpanded(true);
    else if (queueView.length === 0) setQueueExpanded(false);
    previousQueueLen.current = queueView.length;
  }, [queueView.length]);
  const startQueueResize = (event: ReactPointerEvent<HTMLDivElement>) => {
    event.preventDefault();
    if (typeof window === "undefined") return;
    stopQueueResizeRef.current?.();
    const startY = event.clientY;
    const startHeight = queueSectionRef.current?.getBoundingClientRect?.().height ?? 72;
    const maxHeight = Math.max(240, Math.round((window.innerHeight || 800) * 0.65));
    const onMove = (moveEvent: PointerEvent) => {
      const nextHeight = Math.round(Math.max(56, Math.min(maxHeight, startHeight + (startY - moveEvent.clientY))));
      setQueueHeight(nextHeight);
      if (nextHeight >= 110 && queue.current.length > 0) setQueueExpanded(true);
    };
    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", cleanup);
      window.removeEventListener("pointercancel", cleanup);
      if (stopQueueResizeRef.current === cleanup) stopQueueResizeRef.current = null;
    };
    stopQueueResizeRef.current = cleanup;
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", cleanup);
    window.addEventListener("pointercancel", cleanup);
  };
  const [dropSide, setDropSide] = useState<Side | null>(null);
  // 记录悬停中的目标子文件夹，支持将文件直接拖放进子目录并在界面上高亮提示。
  const [dropFolder, setDropFolder] = useState<{ side: Side; path: string } | null>(null);
  const transfer = useRef<Transfer | null>(null);
  const mutationInFlight = useRef(false);
  const alive = useRef(true);
  const permission = useRef(enabled); permission.current = enabled;
  const invokeRef = useRef(invoke); invokeRef.current = invoke;
  const listSequence = useRef({ local: 0, remote: 0 });
  const drag = useRef<{ token: string; side: Side; entries: RemoteFileEntry[]; workspaceId?: string } | null>(null);
  const active = queueView.some(item => !["completed", "cancelled"].includes(item.state));
  const speeds = useRef<Record<string, { offset: number; at: number; speed: number }>>({});
  const [speedView, setSpeedView] = useState<Record<string, number>>({});
  useEffect(() => {
    const now = Date.now();
    const next: Record<string, number> = {};
    for (const item of queueView) {
      const offset = item.state === "completed" ? item.task?.total_bytes ?? item.file?.size ?? item.source?.size ?? 0 : item.task?.offset ?? 0;
      const previous = speeds.current[item.id];
      if (!previous) speeds.current[item.id] = { offset, at: now, speed: 0 };
      else if (offset !== previous.offset && now - previous.at >= 200) {
        const speed = Math.max(0, (offset - previous.offset) / ((now - previous.at) / 1000));
        speeds.current[item.id] = { offset, at: now, speed };
      }
      next[item.id] = speeds.current[item.id]?.speed ?? 0;
    }
    setSpeedView(next);
  }, [queueView]);
  const canStart = enabled && !preparing && !active && !choosing && !mutating && Boolean(workspace);
  const busyTransfer = () => planning.current || queue.current.some(item => !["completed", "cancelled"].includes(item.state));
  const setPane = (side: Side, changes: Partial<Pane>) => setPanes(previous => ({ ...previous, [side]: { ...previous[side], ...changes } }));
  const showTransfer = (value: Transfer) => { if (alive.current) {
    const status = `${value.state}:${value.error ?? ""}`;
    if (loggedTransfers.current.get(value.id) !== status) {
      loggedTransfers.current.set(value.id, status);
      const message = `${value.direction === "upload" ? tr("上传", "Upload") : tr("下载", "Download")} · ${value.name} · ${transferStateLabel(value.state)}${value.error ? ` · ${value.error}` : ""}`;
      record(message, value.state === "failed");
      if (["completed", "failed", "cancelled", "paused"].includes(value.state)) setNotice(message);
    }
 setTransferView({ ...value, task: value.task && { ...value.task } }); setQueueView(queue.current.map(item => ({ ...item, task: item.task && { ...item.task } }))); } };
  const call = async (action: DeviceFileAction, destination?: Destination): Promise<Response> => {
    if ((!alive.current || !permission.current) && action.op !== "cancel") throw new Error("File view was closed or file access was revoked");
    const response = await invokeRef.current<Response>("run_remote_device_files", { ctunId, request: { request_id: crypto.randomUUID(), ...action }, localWorkspaceId: destination?.workspaceId ?? null, destinationPath: destination?.path ?? null, uniqueDownloadName: destination?.uniqueName ?? false });
    if (response.error) throw new Error(response.error);
    return response;
  };
  const localCall = async (workspaceId: string, action: DeviceFileAction): Promise<Response> => {
    if (!alive.current && action.op !== "cancel") throw new Error("File view was closed");
    const response = await invokeRef.current<Response>("run_local_device_files", { workspaceId, request: { request_id: crypto.randomUUID(), ...action } });
    if (response.error) throw new Error(response.error);
    return response;
  };
  const closeWorkspace = (workspaceId: string) => invokeRef.current("close_local_file_workspace", { workspaceId }).catch(() => {});
  const refresh = async (side: Side, nextPath = paneRef.current[side].path, selectedWorkspace = workspaceRef.current?.id, restoring = false): Promise<void> => {
    if (!alive.current || side === "local" && !selectedWorkspace) return;
    const sequence = ++listSequence.current[side];
    setPane(side, { loading: true }); setError("");
    if (nextPath !== paneRef.current[side].path) setEditor(null);
    try {
      const response = side === "local" ? await localCall(selectedWorkspace!, { op: "list", path: nextPath }) : await call({ op: "list", path: nextPath });
      if (alive.current && sequence === listSequence.current[side] && (side !== "local" || workspaceRef.current?.id === selectedWorkspace)) {
        setPane(side, { path: nextPath, entries: response.entries, selected: [] });
        record(`${side === "local" ? tr("本机", "Local") : tr("远端", "Remote")} · ${tr("读取目录", "Read folder")} · ~${nextPath.slice(ROOT.length)}`, false, false);
        try { localStorage.setItem(locationKey(side), nextPath); } catch { /* Storage may be unavailable. */ }
      }
    } catch (reason) {
      if (alive.current && sequence === listSequence.current[side]) {
        if (restoring && nextPath !== ROOT) await refresh(side, ROOT, selectedWorkspace);
        else setError(localizeError(reason));
      }
    }
    finally { if (alive.current && sequence === listSequence.current[side]) setPane(side, { loading: false }); }
  };
  const chooseWorkspace = async (chooseDirectory: boolean) => {
    if (choosingRef.current || busyTransfer() || mutationInFlight.current) return;
    choosingRef.current = true; if (alive.current) { setChoosing(true); setError(""); }
    try {
      const next = await invokeRef.current<Workspace | null>("open_local_file_workspace", { chooseDirectory });
      if (!next) return;
      if (!alive.current) { await closeWorkspace(next.id); return; }
      const previous = workspaceRef.current;
      workspaceRef.current = next; setWorkspace(next); ++listSequence.current.local;
      setPane("local", { ...emptyPane(), path: next.path }); setEditor(null); drag.current = null;
      if (previous && previous.id !== next.id) await closeWorkspace(previous.id);
      await refresh("local", rememberedPath("local"), next.id, true);
    } catch (reason) { if (alive.current) setError(localizeError(reason)); }
    finally { choosingRef.current = false; if (alive.current) setChoosing(false); }
  };
  const cancelTasks = (item: Transfer): Promise<void> => {
    if (item.cancelPending) return item.cancelPending;
    item.cancelPending = (async () => {
    const results = await Promise.allSettled([
      item.task ? call({ op: "cancel", task_id: item.task.task_id }) : Promise.resolve(),
      item.localSourceTask && item.workspaceId ? localCall(item.workspaceId, { op: "cancel", task_id: item.localSourceTask.task_id }) : Promise.resolve(),
    ]);
    item.state = "cancelled";
    const failure = results.find(result => result.status === "rejected");
    if (failure?.status === "rejected") item.error = localizeError(failure.reason);
    if (item.closeWorkspace) { const id = item.closeWorkspace; item.closeWorkspace = undefined; await closeWorkspace(id); }
    })();
    return item.cancelPending;
  };
  useEffect(() => {
    alive.current = true; void chooseWorkspace(false);
    return () => {
      alive.current = false; ++listSequence.current.local; ++listSequence.current.remote; drag.current = null;
      stopQueueResizeRef.current?.();
      const item = transfer.current, current = workspaceRef.current; workspaceRef.current = null;
      if (item && !["completed", "cancelled"].includes(item.state)) {
        item.stop = "cancel"; item.closeWorkspace = current?.id;
        // The running loop cancels both endpoints after its outstanding IPC settles.
        if (item.state !== "running") void cancelTasks(item);
      } else if (current) void closeWorkspace(current.id);
    };
  }, [ctunId]);
  useEffect(() => {
    if (enabled) void refresh("remote", rememberedPath("remote"), undefined, true);
    else {
      const item = transfer.current;
      if (item && !["completed", "cancelled"].includes(item.state)) { item.stop = "cancel"; if (item.state !== "running") void cancelTasks(item).then(() => showTransfer(item)); }
      ++listSequence.current.remote; setPane("remote", { entries: [], selected: [], loading: false });
    }
  }, [ctunId, enabled]);

  const failTransfer = async (item: Transfer, reason: unknown) => {
    item.error = localizeError(reason);
    if (!alive.current || item.stop === "cancel") await cancelTasks(item);
    else { if (!item.task && item.localSourceTask) await cancelTasks(item); item.state = "failed"; }
    showTransfer(item);
  };
  const pump = async (item: Transfer) => {
    item.state = "running"; item.error = undefined; showTransfer(item);
    try {
      if (!item.task) throw new Error(tr("传输任务未建立", "Transfer was not started"));
      let task: FileProgress = item.task;
      while (task.offset < task.total_bytes && !item.stop && alive.current) {
        const offset = task.offset;
        let response: Response;
        if (item.direction === "upload") {
          let bytes: number[];
          if (item.file) bytes = Array.from(new Uint8Array(await item.file.slice(offset, offset + CHUNK).arrayBuffer()));
          else {
            if (!item.localSourceTask || !item.workspaceId) throw new Error("Local source unavailable");
            const chunk = await localCall(item.workspaceId, { op: "download_chunk", task_id: item.localSourceTask.task_id, offset });
            if (!chunk.bytes || chunk.bytes.length > CHUNK || !chunk.task || chunk.task.task_id !== item.localSourceTask.task_id || chunk.task.offset !== offset + chunk.bytes.length || chunk.task.total_bytes !== task.total_bytes) throw new Error("Invalid local file chunk");
            item.localSourceTask = chunk.task; bytes = chunk.bytes;
          }
          // Reading a Blob/native file is async: never submit a chunk after teardown.
          if (!alive.current || item.stop) break;
          response = await call({ op: "upload_chunk", task_id: task.task_id, offset, bytes });
        } else response = await call({ op: "download_chunk", task_id: task.task_id, offset });
        if (!response.task || response.task.task_id !== task.task_id || response.task.total_bytes !== task.total_bytes || response.task.direction !== task.direction || response.task.offset <= offset) throw new Error(tr("传输未取得进展，请重试", "Transfer made no progress; retry to resume"));
        task = response.task; item.task = task; showTransfer(item);
      }
      if (!alive.current || item.stop === "cancel") await cancelTasks(item);
      else if (item.stop === "pause") item.state = "paused";
      else {
        // Check the local source before committing its remote destination.
        if (item.localSourceTask && item.workspaceId) { await localCall(item.workspaceId, { op: "finish", task_id: item.localSourceTask.task_id }); item.localSourceTask = undefined; }
        if (!alive.current || item.stop === "cancel") { await cancelTasks(item); return; }
        const response = await call({ op: "finish", task_id: task.task_id });
        item.task = response.task || item.task; item.saved = response.saved_path || undefined; item.state = "completed";
        if (alive.current) { void refresh("local"); void refresh("remote"); }
        if (item.openAfterDownload && alive.current && permission.current && !item.stop && item.workspaceId) {
          showTransfer(item);
          const savedName = item.saved?.split(/[\\/]/).pop();
          if (savedName) await openLocalFile(item.workspaceId, `${item.destination.slice(0, item.destination.lastIndexOf("/"))}/${savedName}`, item.name);
          else setError(tr("下载完成，但未返回保存位置，无法打开", "Download completed without a saved location; unable to open"));
        }
        if (item.closeWorkspace) { const id = item.closeWorkspace; item.closeWorkspace = undefined; await closeWorkspace(id); }
      }
    } catch (reason) { await failTransfer(item, reason); }
    showTransfer(item);
  };
  const drain = async () => {
    if (draining.current || queuePaused.current || !alive.current || !permission.current) return;
    draining.current = true;
    try {
      for (const item of queue.current) {
        if (!alive.current || !permission.current || queuePaused.current) break;
        if (item.state !== "queued") continue;
        const parent = queue.current.find(value => value.directory && item.destination.startsWith(value.destination + "/") && value.state !== "completed");
        if (parent) { if (["cancelled", "failed"].includes(parent.state)) item.state = "cancelled"; continue; }
        transfer.current = item; item.state = "running"; showTransfer(item);
        try {
          if (item.directory) {
            if (item.direction === "upload") await call({ op: "mkdir", path: item.destination });
            else await localCall(item.workspaceId!, { op: "mkdir", path: item.destination });
            item.state = "completed";
          } else {
            let total = item.file?.size ?? item.source!.size;
            if (item.direction === "upload" && !item.file) {
              const source = await localCall(item.workspaceId!, { op: "begin_download", path: item.source!.path });
              if (!source.task) throw new Error("Local transfer was not started");
              item.localSourceTask = source.task; total = source.task.total_bytes;
              if (total !== item.source!.size) throw new Error("Source file changed after batch planning");
            }
            if (!alive.current || item.stop === "cancel") { await cancelTasks(item); continue; }
            const response = item.direction === "upload"
              ? await call({ op: "begin_upload", path: item.destination, total_bytes: total })
              : await call({ op: "begin_download", path: item.source!.path }, { workspaceId: item.workspaceId!, path: item.destination.slice(0, item.destination.lastIndexOf("/")), uniqueName: item.openAfterDownload });
            if (!response.task) throw new Error("Transfer was not started");
            item.task = response.task;
            if (response.task.total_bytes !== total) { item.stop = "cancel"; await cancelTasks(item); throw new Error("Source file changed after batch planning"); }
            await pump(item);
          }
        } catch (reason) { await failTransfer(item, reason); }
        showTransfer(item);
        if (!item.directory && ["paused", "failed"].includes(item.state)) break;
        // A failed folder must never merge children into an existing directory.
        if (item.directory && item.state !== "completed") {
          for (const child of queue.current) if (child.state === "queued" && child.destination.startsWith(item.destination + "/")) child.state = "cancelled";
          showTransfer(item);
        }
      }
    } finally { draining.current = false; const item = transfer.current; if (!alive.current && item?.closeWorkspace) { const id = item.closeWorkspace; item.closeWorkspace = undefined; await closeWorkspace(id); }
      if (alive.current && !queuePaused.current && !["paused", "failed"].includes(item?.state ?? "") && queue.current.some(value => value.state === "queued" && !queue.current.some(parent => parent.directory && value.destination.startsWith(parent.destination + "/") && parent.state !== "completed"))) void drain();
    }
  };
  const start = async (sourceSide: Side, entry: File | RemoteFileEntry | (File | RemoteFileEntry)[], destinationPath?: string, openAfterDownload = false) => {
    if (!alive.current || !permission.current || choosingRef.current || mutationInFlight.current || busyTransfer() || !workspaceRef.current) return;
    planning.current = true; planningCancelled.current = false; setPreparing(true); setError("");
    const workspaceId = workspaceRef.current.id;
    const destination = destinationPath ?? paneRef.current[sourceSide === "local" ? "remote" : "local"].path;
    const planned: Transfer[] = []; let bytes = 0;
    const visit = async (value: File | RemoteFileEntry, parent: string, depth: number): Promise<void> => {
      if (!alive.current || !permission.current || planningCancelled.current) throw new Error("File batch planning was cancelled");
      if (depth > 32 || planned.length >= 2000) throw new Error("A batch supports at most 2,000 entries and 32 folder levels");
      if (!value.name || /[\\/\x00-\x1f:]/.test(value.name) || value.name === "." || value.name === "..") throw new Error("Unsafe file name");
      const file = value instanceof File ? value : undefined;
      const source = file ? undefined : value as RemoteFileEntry;
      if (!source?.is_dir && (!Number.isSafeInteger(value.size) || value.size < 0 || value.size > MAX_FILE)) throw new Error("Each file can be up to 2 GiB");
      bytes += source?.is_dir ? 0 : value.size;
      if (bytes > 8 * 1024 ** 3) throw new Error("A batch can contain up to 8 GiB");
      const target = `${parent}/${value.name}`;
      planned.push({ id: crypto.randomUUID(), openAfterDownload, directory: source?.is_dir, name: value.name, file, source, workspaceId, destination: target, direction: sourceSide === "local" ? "upload" : "download", task: null, stop: null, state: "queued" });
      if (source?.is_dir) {
        const response = sourceSide === "local" ? await localCall(workspaceId, { op: "copy_list", path: source.path }) : await call({ op: "copy_list", path: source.path });
        for (const child of response.entries) {
          if (child.path !== `${source.path}/${child.name}`) throw new Error("Invalid folder entry");
          await visit(child, target, depth + 1);
        }
      }
    };
    try {
      for (const value of Array.isArray(entry) ? entry : [entry]) await visit(value, destination, 0);
      if (new Set(planned.map(item => item.destination)).size !== planned.length) throw new Error("Duplicate destinations in batch");
      if (!alive.current || !permission.current || planningCancelled.current || workspaceRef.current?.id !== workspaceId) return;
      queue.current = planned; queuePaused.current = false;
      if (planned[0]) showTransfer(planned[0]);
    } catch (reason) { if (alive.current && !planningCancelled.current) setError(localizeError(reason)); }
    finally { planning.current = false; if (alive.current) setPreparing(false); }
    void drain();
  };
  const resume = async () => {
    const item = transfer.current; if (!alive.current || !enabled || !item?.task || item.stop === "cancel" || item.cancelPending || !["paused", "failed"].includes(item.state)) return;
    item.stop = null; item.state = "running"; showTransfer(item);
    try {
      const response = await call({ op: "status", task_id: item.task.task_id });
      if (!response.task) throw new Error(tr("任务已过期，请重新传输", "Task expired; start a new transfer"));
      item.task = response.task; await pump(item);
    } catch (reason) { await failTransfer(item, reason); }
    void drain();
  };
  const cancel = async () => {
    const item = transfer.current; if (!item) return;
    item.stop = "cancel";
    if (item.state === "running") { showTransfer(item); return; }
    showTransfer(item); await cancelTasks(item); showTransfer(item); void drain();
  };
  /** 通过零字节 begin_upload + finish 创建空白文件，天然兼容本机沙盒与远端节点协议。 */
  const createEmptyFile = async (side: Side, path: string, workspaceId?: string) => {
    const exec = (action: DeviceFileAction) => side === "local" ? localCall(workspaceId!, action) : call(action);
    const began = await exec({ op: "begin_upload", path, total_bytes: 0 });
    const taskId = began.task?.task_id;
    if (!taskId) throw new Error(tr("创建文件失败：未返回任务句柄", "Failed to create file: missing task handle"));
    try {
      await exec({ op: "finish", task_id: taskId });
    } catch (reason) {
      await exec({ op: "cancel", task_id: taskId }).catch(() => {});
      throw reason;
    }
  };
  const mutate = async () => {
    if (!alive.current || !enabled || !editor || choosingRef.current || mutationInFlight.current || busyTransfer()) return;
    mutationInFlight.current = true; setMutating(true); setError("");
    const sideLabel = editor.side === "local" ? tr("本机", "Local") : tr("远端", "Remote");
    const exec = (action: DeviceFileAction) => editor.side === "local" ? localCall(editor.workspaceId!, action) : call(action);
    try {
      if (editor.kind === "batch_mkdir") {
        const parsed = parseBatchFolderPaths(name);
        if (parsed.error) throw new Error(parsed.error);
        if (parsed.invalid.length > 0) throw new Error(`${tr("目录名包含无效字符或路径格式", "Invalid folder path")}: ${parsed.invalid[0]}`);
        if (parsed.paths.length === 0) throw new Error(tr("请输入至少一个目录名称", "Enter at least one folder name"));
        let created = 0;
        let skipped = 0;
        for (const relative of parsed.paths) {
          try {
            await exec({ op: "mkdir", path: `${editor.parent}/${relative}` });
            created += 1;
          } catch (reason) {
            // 若嵌套父目录已存在则跳过并继续创建子目录，仅当目标明确已存在且无其他错误时计数。
            if (/already exists|file exists/i.test(String(reason))) skipped += 1;
            else throw reason;
          }
        }
        if (alive.current) {
          setEditor(null);
          notify(skipped > 0
            ? `${sideLabel} · ${tr(`已批量创建 ${created} 个目录（跳过 ${skipped} 个已存在）`, `Created ${created} folders (${skipped} already existed)`)}`
            : `${sideLabel} · ${tr(`已批量创建 ${created} 个目录`, `Created ${created} folders`)}`);
          await refresh(editor.side);
        }
        return;
      }
      if (editor.kind === "mkfile") {
        const targetName = name.trim();
        await createEmptyFile(editor.side, `${editor.parent}/${targetName}`, editor.workspaceId);
        if (alive.current) {
          setEditor(null);
          notify(`${sideLabel} · ${tr("已新建文件", "File created")} · ${targetName}`);
          await refresh(editor.side);
        }
        return;
      }
      if (editor.kind === "delete" && editor.entries && editor.entries.length > 1) {
        const targets = editor.entries;
        for (const item of targets) {
          await exec({ op: "delete", path: item.path, confirmed: true });
        }
        if (alive.current) {
          setEditor(null);
          notify(`${sideLabel} · ${tr(`已删除 ${targets.length} 项`, `Deleted ${targets.length} items`)}`);
          await refresh(editor.side);
        }
        return;
      }
      const action: DeviceFileAction = editor.kind === "delete" && editor.entry ? { op: "delete", path: editor.entry.path, confirmed: true }
        : editor.kind === "rename" && editor.entry ? { op: "rename", path: editor.entry.path, destination: `${editor.parent}/${name}` }
        : { op: "mkdir", path: `${editor.parent}/${name}` };
      await exec(action);
      if (alive.current) { setEditor(null); notify(`${sideLabel} · ${{ mkdir: tr("已新建文件夹", "Folder created"), rename: tr("已重命名", "Renamed"), delete: tr("已删除", "Deleted") }[editor.kind]} · ${editor.entry?.name ?? name}${editor.kind === "rename" ? ` → ${name}` : ""}`); await refresh(editor.side); }
    } catch (reason) { if (alive.current) setError(localizeError(reason)); }
    finally { mutationInFlight.current = false; if (alive.current) setMutating(false); }
  };
  const openLocalFile = async (workspaceId: string, path: string, filename: string) => {
    try {
      await invokeRef.current("open_local_workspace_file", { workspaceId, path });
      if (alive.current) notify(`${tr("已请求系统打开", "Requested system to open")} · ${filename}`);
    } catch (reason) { if (alive.current) setError(`${tr("打开失败", "Open failed")} · ${filename} · ${localizeError(reason)}`); }
  };
  const openEntry = (side: Side, entry: RemoteFileEntry) => {
    if (!permission.current || !alive.current) return;
    if (entry.is_dir) { void refresh(side, entry.path); return; }
    if (!canStart) return;
    if (side === "remote") {
      notify(`${tr("正在下载到本机，完成后打开", "Downloading locally, then opening")} · ${entry.name}`);
      void start(side, entry, undefined, true);
    } else if (workspaceRef.current) void openLocalFile(workspaceRef.current.id, entry.path, entry.name);
  };
  const editEntry = (side: Side, kind: Editor["kind"], entry?: RemoteFileEntry, entries?: RemoteFileEntry[]) => {
    setEditor({ kind, side, parent: paneRef.current[side].path, workspaceId: side === "local" ? workspaceRef.current?.id : undefined, entry, entries });
    setName(kind === "rename" ? entry?.name ?? "" : "");
  };
  const copyText = async (text: string, labelZh: string, labelEn: string) => {
    try {
      await navigator.clipboard.writeText(text);
      notify(`${tr(labelZh, labelEn)} · ${text}`);
    } catch (reason) {
      setError(localizeError(reason));
    }
  };
  const batchParsed = editor?.kind === "batch_mkdir" ? parseBatchFolderPaths(name) : null;
  const safeName = editor?.kind === "batch_mkdir"
    ? Boolean(batchParsed && !batchParsed.error && batchParsed.invalid.length === 0 && batchParsed.paths.length > 0)
    : isValidFileName(editor?.kind === "mkfile" ? name.trim() : name);
  const startDroppedEntries = async (event: React.DragEvent, targetPath: string) => {
    if (!alive.current || !permission.current || choosingRef.current || mutationInFlight.current || busyTransfer() || !workspaceRef.current) return;
    // Claim planning synchronously before awaiting webkitGetAsEntry traversal so double-drops cannot race.
    planning.current = true; planningCancelled.current = false; setPreparing(true); setError("");
    const workspaceId = workspaceRef.current.id;
    let shouldDrain = false;
    try {
      const { items } = await readDroppedItems(event.dataTransfer);
      if (!alive.current || !permission.current || planningCancelled.current || workspaceRef.current?.id !== workspaceId) return;
      if (items.length === 0) return;
      const planned: Transfer[] = items.map(item => ({
        id: crypto.randomUUID(),
        directory: item.kind === "dir",
        name: item.name,
        file: item.kind === "file" ? item.file : undefined,
        workspaceId,
        destination: `${targetPath}/${item.relativePath}`,
        direction: "upload",
        task: null,
        stop: null,
        state: "queued",
      }));
      if (new Set(planned.map(item => item.destination)).size !== planned.length) throw new Error("Duplicate destinations in batch");
      queue.current = planned; queuePaused.current = false;
      if (planned[0]) showTransfer(planned[0]);
      shouldDrain = true;
    } catch (reason) {
      if (alive.current && !planningCancelled.current) setError(localizeError(reason));
    } finally {
      planning.current = false;
      if (alive.current) setPreparing(false);
    }
    if (shouldDrain) void drain();
  };
  const onDrop = (side: Side, event: React.DragEvent, destinationPath = paneRef.current[side].path) => {
    event.preventDefault(); event.stopPropagation(); setDropSide(null); setDropFolder(null);
    if (!canStart) return;
    const encoded = event.dataTransfer.getData(FILE_DRAG_MIME);
    if (encoded) {
      const source = drag.current; drag.current = null;
      let payload: { token?: string; ctunId?: string }; try { payload = JSON.parse(encoded); } catch { return; }
      if (!payload || typeof payload !== "object" || !source || payload.ctunId !== ctunId || payload.token !== source.token || source.side === side || source.workspaceId !== workspaceRef.current?.id || !source.entries.length) return;
      // 跨栏拖放支持多选批量与子文件夹投递，投递前逐项校验文件元信息未过期。
      const verified: RemoteFileEntry[] = [];
      for (const dragged of source.entries) {
        const listed = paneRef.current[source.side].entries.find(entry => entry.path === dragged.path);
        if (!listed || listed.size !== dragged.size || listed.modified_ms !== dragged.modified_ms || listed.is_dir !== dragged.is_dir) return;
        verified.push(dragged);
      }
      void start(source.side, verified.length === 1 ? verified[0] : verified, destinationPath);
    } else {
      // External OS files/folders dropped anywhere on the file manager upload straight to the remote folder.
      const remoteTarget = side === "remote" ? destinationPath : paneRef.current.remote.path;
      if (hasDroppedDirectoryEntry(event.dataTransfer)) {
        void startDroppedEntries(event, remoteTarget);
      } else if (event.dataTransfer.files.length === 1) {
        void start("local", event.dataTransfer.files[0], remoteTarget);
      } else if (event.dataTransfer.files.length) {
        void start("local", Array.from(event.dataTransfer.files), remoteTarget);
      }
    }
  };
  const paneView = (side: Side) => {
    const pane = panes[side], local = side === "local", title = local ? tr("本机", "This device") : tr("远端", "Remote device");
    const rootLabel = local ? workspace?.label || tr("正在打开本机目录…", "Opening local folder…") : tr("用户目录", "Home");
    const selectedEntries = pane.entries.filter(entry => pane.selected.includes(entry.path));
    const selected = selectedEntries[0];
    const disabled = !enabled || local && !workspace;
    const edit = (kind: Editor["kind"], entry?: RemoteFileEntry, entries?: RemoteFileEntry[]) => editEntry(side, kind, entry, entries);
    const copy = (entry: RemoteFileEntry) => void start(side, entry);
    const openContextMenu = (clientX: number, clientY: number, entry?: RemoteFileEntry) => {
      if (disabled || pane.loading) return;
      if (entry && !pane.selected.includes(entry.path)) setPane(side, { selected: [entry.path] });
      setContextMenu({
        side,
        entry,
        x: Math.max(4, Math.min(clientX, window.innerWidth - 196)),
        y: Math.max(4, Math.min(clientY, window.innerHeight - 360)),
      });
    };
    return <section className={`file-pane${dropSide === side ? " is-drop-target" : ""}`} aria-label={title} key={side}
      onDragOver={event => {
        event.preventDefault();
        const external = hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME);
        const allowed = canStart && (external || !drag.current || drag.current.side !== side);
        event.dataTransfer.dropEffect = allowed ? "copy" : "none";
        // Highlight remote pane for external OS drops even when hovering over the local pane.
        setDropSide(allowed ? (external ? "remote" : side) : null);
      }}
      onDragLeave={event => { if (!event.currentTarget.contains(event.relatedTarget as Node)) { setDropSide(null); setDropFolder(null); } }}
      onDrop={event => onDrop(side, event)}
      onKeyDown={event => {
        const tag = (event.target as HTMLElement | null)?.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
        if (event.altKey && event.key === (local ? "ArrowRight" : "ArrowLeft") && selectedEntries.length > 0) { event.preventDefault(); void start(side, selectedEntries); }
        else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a" && pane.entries.length > 0) { event.preventDefault(); setPane(side, { selected: pane.entries.map(item => item.path) }); }
        else if (event.key === "F2" && selectedEntries.length === 1 && canStart) { event.preventDefault(); edit("rename", selectedEntries[0]); }
        else if (event.key === "Delete" && selectedEntries.length > 0 && canStart) { event.preventDefault(); edit("delete", selectedEntries[0], selectedEntries); }
      }}>
      <header className="file-pane-heading"><h3>{local ? <HardDrive size={17} aria-hidden="true" /> : <Monitor size={17} aria-hidden="true" />}{title}</h3>
        <small>{pane.selected.length > 0 ? tr(`已选 ${pane.selected.length} / ${pane.entries.length} 项`, `${pane.selected.length} / ${pane.entries.length} selected`) : `${pane.entries.length} ${tr("项", "items")}`}</small>
      </header>
      <div className="file-browser-toolbar">
        <button className="outline" aria-label={`${title}: ${tr("上级目录", "Parent folder")}`} title={tr("上级目录", "Parent folder")} disabled={disabled || pane.loading || pane.path === ROOT} onClick={() => void refresh(side, pane.path.slice(0, pane.path.lastIndexOf("/")))}><ArrowLeft size={16} aria-hidden="true" /></button>
        <strong title={`${rootLabel}${pane.path.slice(ROOT.length)}`}>{rootLabel}{pane.path.slice(ROOT.length)}</strong>
        <button className="outline" aria-label={`${title}: ${tr("刷新文件列表", "Refresh files")}`} title={tr("刷新", "Refresh")} disabled={disabled || pane.loading} onClick={() => void refresh(side)}><RefreshCw size={16} aria-hidden="true" /></button>
        <button className="outline" aria-label={`${title}: ${tr("新建文件", "New file")}`} title={tr("新建文件", "New file")} disabled={disabled || mutating || Boolean(active)} onClick={() => edit("mkfile")}><FilePlus size={16} aria-hidden="true" /></button>
        <button className="outline" aria-label={`${title}: ${tr("新建文件夹", "New folder")}`} title={tr("新建文件夹", "New folder")} disabled={disabled || mutating || Boolean(active)} onClick={() => edit("mkdir")}><FolderPlus size={16} aria-hidden="true" /></button>
      </div>
      <div className="file-pane-copy"><button className="outline" disabled={!canStart || !selected} onClick={() => void start(side, selectedEntries)}>{local ? <Upload size={15} aria-hidden="true" /> : <Download size={15} aria-hidden="true" />}{local ? tr("复制到远端 →", "Copy to remote →") : tr("← 复制到本机", "← Copy to this device")}</button><small>{local ? "Alt + →" : "Alt + ←"}</small></div>
      <div className="file-table" role="table" aria-label={title} aria-busy={pane.loading}>
        <div className="file-table-head" role="row"><span /><span>{tr("名称", "Name")}</span><span>{tr("大小", "Size")}</span><span>{tr("类型", "Type")}</span><span /></div>
        {pane.loading && <p className="remote-files-hint" role="status">{tr("正在读取文件列表…", "Loading files…")}</p>}
        {!pane.loading && pane.entries.length === 0 && <p className="remote-files-hint" onContextMenu={event => {
          event.preventDefault();
          menuTrigger.current = event.currentTarget;
          openContextMenu(event.clientX, event.clientY);
        }}>{tr("此文件夹为空（可直接拖入文件，或右键新建文件与目录）", "This folder is empty (drag files here or right-click to create files or folders)")}</p>}
        {pane.entries.map(entry => {
          const kind = entry.is_dir ? tr("文件夹", "Folder") : entry.name.includes(".") ? entry.name.slice(entry.name.lastIndexOf(".") + 1).toUpperCase() : tr("文件", "File");
          const isContextTarget = contextMenu?.side === side && contextMenu.entry?.path === entry.path;
          const isDropFolder = Boolean(entry.is_dir && dropFolder?.side === side && dropFolder.path === entry.path);
          return <div className={`remote-file-row file-table-row${pane.selected.includes(entry.path) ? " is-selected" : ""}${isContextTarget ? " is-context-target" : ""}${isDropFolder ? " is-drop-folder" : ""}`} role="row" key={entry.path}
          onContextMenu={event => {
            event.preventDefault();
            event.stopPropagation?.();
            menuTrigger.current = event.currentTarget.querySelector<HTMLButtonElement>(".remote-file-name");
            openContextMenu(event.clientX, event.clientY, entry);
          }}
          draggable={canStart} onDragStart={event => {
            if (!canStart) { event.preventDefault(); return; }
            const draggedEntries = pane.selected.includes(entry.path) && selectedEntries.length > 0 ? selectedEntries : [entry];
            const token = crypto.randomUUID();
            drag.current = { token, side, entries: draggedEntries.map(item => ({ ...item })), workspaceId: workspaceRef.current?.id };
            event.dataTransfer.effectAllowed = "copy";
            event.dataTransfer.setData(FILE_DRAG_MIME, JSON.stringify({ ctunId, token }));
            setPane(side, { selected: draggedEntries.map(item => item.path) });
          }} onDragEnd={() => { drag.current = null; setDropSide(null); setDropFolder(null); }}
          onDragOver={entry.is_dir ? event => {
            event.preventDefault(); event.stopPropagation();
            const external = hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME);
            const allowed = canStart && (external || !drag.current || drag.current.side !== side);
            event.dataTransfer.dropEffect = allowed ? "copy" : "none";
            if (allowed) {
              if (external && side === "local") { setDropSide("remote"); setDropFolder(null); }
              else { setDropSide(side); setDropFolder({ side, path: entry.path }); }
            }
            else { setDropSide(null); setDropFolder(null); }
          } : undefined}
          onDragLeave={entry.is_dir ? event => {
            if (!event.currentTarget.contains(event.relatedTarget as Node)) {
              setDropFolder(current => current?.side === side && current.path === entry.path ? null : current);
            }
          } : undefined}
          onDrop={entry.is_dir ? event => onDrop(side, event, entry.path) : undefined}>
          <input type="checkbox" aria-label={`${tr("选择", "Select")} ${entry.name}`} checked={pane.selected.includes(entry.path)} disabled={disabled || Boolean(active)} onChange={event => setPane(side, { selected: event.target.checked ? [...pane.selected, entry.path] : pane.selected.filter(path => path !== entry.path) })} />
          <button className="remote-file-name" disabled={disabled || pane.loading} onClick={() => entry.is_dir ? openEntry(side, entry) : setPane(side, { selected: [entry.path] })} onDoubleClick={() => { if (!entry.is_dir) openEntry(side, entry); }}
            aria-label={`${entry.is_dir ? tr("打开文件夹", "Open folder") : tr("选择文件", "Select file")} ${entry.name}`} aria-pressed={entry.is_dir ? undefined : pane.selected.includes(entry.path)}>
            {entry.is_dir ? <Folder size={16} aria-hidden="true" /> : <FileIcon size={16} aria-hidden="true" />}<span>{entry.name}</span>
          </button>
          <span className="file-cell">{entry.is_dir ? "—" : formatFileSize(entry.size)}</span>
          <span className="file-cell">{kind}</span>
          <div className="remote-file-actions">
            <button className="icon-button" disabled={!canStart} aria-label={`${local ? tr("上传", "Upload") : tr("下载", "Download")} ${entry.name}`} title={local ? tr("上传到远端", "Upload") : tr("下载到本机", "Download")} onClick={() => copy(entry)}>{local ? <Upload size={15} aria-hidden="true" /> : <Download size={15} aria-hidden="true" />}</button>
            <button className="icon-button" disabled={disabled || mutating || choosing || Boolean(active)} aria-label={`${tr("重命名", "Rename")} ${entry.name}`} title={tr("重命名", "Rename")} onClick={() => edit("rename", entry)}><Pencil size={15} aria-hidden="true" /></button>
            <button className="icon-button" disabled={disabled || mutating || choosing || Boolean(active)} aria-label={`${tr("删除", "Delete")} ${entry.name}`} title={tr("删除", "Delete")} onClick={() => edit("delete", entry)}><Trash2 size={15} aria-hidden="true" /></button>
          </div>
        </div>;
        })}
        {/* 独立的列表空白填充区，确保右键空白处时无需将 onContextMenu 挂在行祖先节点上 */}
        <div className="file-table-blank" onContextMenu={event => {
          event.preventDefault();
          menuTrigger.current = event.currentTarget;
          openContextMenu(event.clientX, event.clientY);
        }} />
      </div>
    </section>;
  };
  const latestLog = operationLog[operationLog.length - 1];
  const completedCount = queueView.filter(item => item.state === "completed").length;
  const menuPane = contextMenu ? panes[contextMenu.side] : null;
  const menuSelectedEntries = contextMenu && menuPane ? menuPane.entries.filter(value => menuPane.selected.includes(value.path)) : [];
  const menuTargets = contextMenu?.entry
    ? (menuSelectedEntries.length > 0 ? menuSelectedEntries : [contextMenu.entry])
    : [];
  const menuDisplayPath = (side: Side) => {
    const label = side === "local" ? workspace?.label || tr("本机目录", "Local folder") : tr("用户目录", "Home");
    return `${label}${panes[side].path.slice(ROOT.length)}`;
  };
  return <div
    className="remote-files"
    onDragOver={event => {
      if (!hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME)) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = canStart ? "copy" : "none";
      setDropSide(canStart ? "remote" : null);
    }}
    onDrop={event => {
      if (!hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME)) return;
      onDrop("remote", event, paneRef.current.remote.path);
    }}
  >
    {/* 顶部精简为单行工具栏，操作说明与传输限制收拢至 Tooltip，释放双栏文件列表高度。 */}
    <div className="remote-files-summary">
      <div className="file-tooltip-anchor">
        <button type="button" className="file-tooltip-trigger" aria-label={tr("文件传输说明与限制", "File transfer tips and limits")}>
          <Info size={14} aria-hidden="true" />
          <span>{tr("传输说明与限制", "Tips & limits")}</span>
        </button>
        <span role="tooltip" className="file-tooltip-card">
          <strong>{tr("操作提示", "Quick tips")}</strong>
          <span>{tr("支持直接拖放文件上传/下载（含从系统拖入远端栏或跨栏互拖）；右键文件或空白处可打开、传输、新建、批量建目录、重命名或删除。", "Drag files between panes or from your system onto the remote pane to transfer. Right-click any item or blank area to open, transfer, create, rename or delete.")}</span>
          <span>{tr("单个文件最大 2 GiB。支持暂停和继续；空闲 15 分钟后过期。支持文件夹和多选批量复制。每批最多 2,000 项、8 GiB、32 层目录。", "Up to 2 GiB per file. Pause and resume; idle transfers expire after 15 minutes. Folders and multiple selections are supported. Up to 2,000 entries, 8 GiB and 32 folder levels per batch.")}</span>
        </span>
      </div>
      {/* 将操作日志从右下角并入顶部同一行右侧，消除底部多余角标并为传输进度条留出完整宽度。 */}
      <div className="remote-files-summary-actions">
        {preparing && <span className="remote-files-preparing" role="status">{tr("正在检查批量文件…", "Checking batch files…")} <button className="outline" onClick={() => { planningCancelled.current = true; }}>{tr("取消", "Cancel")}</button></span>}
        <details className="file-operation-log">
          <summary>
            <span className="file-tooltip-anchor">
              <span className="file-log-summary-pill"><ScrollText size={13} aria-hidden="true" />{tr("操作日志", "Operation log")} · {operationLog.length}</span>
              <span role="tooltip" className="file-tooltip-card is-right">
                <strong>{tr("最近操作", "Latest activity")}</strong>
                <span>{latestLog ? `${latestLog.time} · ${latestLog.message}` : tr("本次会话尚无操作记录（最多保留 200 条）", "No activity yet (keeps latest 200 in this session)")}</span>
              </span>
            </span>
          </summary>
          <ol>{operationLog.length === 0 ? <li><span>{tr("暂无操作记录", "No operations yet")}</span></li> : operationLog.map(item => <li key={item.id} className={item.failed ? "is-error" : undefined}><time>{item.time}</time><span>{item.message}</span></li>)}</ol>
        </details>
      </div>
    </div>
    <div className="file-panes">{paneView("local")}{paneView("remote")}</div>
    {editor && <form className="remote-file-editor" onSubmit={event => { event.preventDefault(); void mutate(); }}>
      {editor.kind === "delete" ? <p>{editor.entries && editor.entries.length > 1
        ? tr(`确认删除选中的 ${editor.entries.length} 项？仅删除文件或空文件夹，无法撤销。`, `Confirm deletion of ${editor.entries.length} selected items? Only files or empty folders will be deleted. This cannot be undone.`)
        : <>{tr("确认删除", "Confirm deletion of")} <strong>{editor.entry?.name}</strong>？ {tr("仅删除此文件或空文件夹，无法撤销。", "Only this file or empty folder will be deleted. This cannot be undone.")}</>}</p>
        : editor.kind === "batch_mkdir" ? <label>
            <span>{tr("批量创建目录（每行或逗号分隔，支持如 docs/api 嵌套路径）", "Batch create folders (one per line or comma-separated; supports nested paths like docs/api)")}</span>
            <textarea autoFocus rows={3} value={name} maxLength={4000} placeholder={tr("例如：\ndocs/api\ndocs/guides, assets/images", "e.g.\ndocs/api\ndocs/guides, assets/images")} onChange={event => setName(event.target.value)} />
            {batchParsed && (batchParsed.error || batchParsed.invalid.length > 0) && <small className="remote-file-editor-warn">{batchParsed.error ?? `${tr("存在无效路径", "Invalid path")}: ${batchParsed.invalid[0]}`}</small>}
          </label>
          : <label>{editor.kind === "mkdir" ? tr("文件夹名称", "Folder name") : editor.kind === "mkfile" ? tr("文件名称", "File name") : tr("新名称", "New name")}<input autoFocus value={name} maxLength={200} placeholder={editor.kind === "mkdir" ? tr("输入新文件夹名称", "Enter new folder name") : editor.kind === "mkfile" ? tr("输入新文件名称（如 notes.txt）", "Enter new file name (e.g. notes.txt)") : tr("输入新名称", "Enter new name")} onChange={event => setName(event.target.value)} /></label>}
      <div className="remote-file-actions"><button className="outline" type="button" disabled={mutating} onClick={() => setEditor(null)}>{tr("取消", "Cancel")}</button><button className="outline" disabled={mutating || choosing || Boolean(active) || editor.kind !== "delete" && !safeName}>{editor.kind === "delete" ? tr("确认删除", "Delete permanently") : editor.kind === "batch_mkdir" ? tr("批量创建", "Create folders") : tr("保存", "Save")}</button></div>
    </form>}
    {transferView && !["completed", "cancelled"].includes(transferView.state) && <section className="remote-file-transfer" aria-label={tr("文件传输", "File transfer")}>
      <div className="remote-file-transfer-heading"><strong>{transferView.name}</strong><span>{transferView.direction === "upload" ? tr("本机 → 远端", "This device → Remote") : tr("远端 → 本机", "Remote → This device")} · {transferStateLabel(transferView.state)}</span></div>
      <p className="remote-file-destination">{tr("目标目录", "Destination folder")}: {transferView.destination.slice(ROOT.length)}</p>
      <progress aria-label={tr("传输进度", "Transfer progress")} value={transferView.task?.completed ? transferView.task.total_bytes || 1 : transferView.task?.offset ?? 0} max={transferView.task?.total_bytes || 1} />
      <div className="remote-file-transfer-heading"><span>{formatFileSize(transferView.task?.offset ?? 0)} / {formatFileSize(transferView.task?.total_bytes ?? transferView.file?.size ?? transferView.source?.size ?? 0)}</span><div className="remote-file-actions">
        {transferView.state === "running" && <button className="outline" disabled={Boolean(transferView.stop)} onClick={() => { if (transfer.current) { transfer.current.stop = "pause"; showTransfer(transfer.current); } }}><Pause size={15} aria-hidden="true" />{tr("暂停", "Pause")}</button>}
        {["paused", "failed"].includes(transferView.state) && transferView.task && <button className="outline" disabled={!enabled || transferView.stop === "cancel" || Boolean(transferView.cancelPending)} onClick={() => void resume()}><Play size={15} aria-hidden="true" />{tr("继续", "Resume")}</button>}
        {active && <button className="outline" disabled={transferView.stop === "cancel" && transferView.state === "running"} onClick={() => void cancel()}><X size={15} aria-hidden="true" />{tr("取消传输", "Cancel transfer")}</button>}
      </div></div>
      {transferView.error && <p role="alert">{transferView.error}</p>}{transferView.saved && <p className="remote-file-saved" role="status">{tr("已保存至", "Saved to")} {transferView.saved}</p>}
    </section>}
    {(error || notice) && <div className="remote-files-toast">
      {error && <p className="connection-error" role="alert">{error}</p>}
      {notice && <p className="remote-files-notice" role="status">{notice}</p>}
      <button type="button" className="icon-button" aria-label={tr("关闭提示", "Dismiss notice")} onClick={() => { setError(""); setNotice(""); }}><X size={14} aria-hidden="true" /></button>
    </div>}
    {/* 底部状态条独占整行渲染文件传输队列，传输进度条铺满整行并支持上沿拖拽增高。 */}
    <footer className="remote-files-footer">
      <section ref={queueSectionRef} className="remote-file-queue" data-empty={queueView.length === 0 ? "true" : "false"} data-expanded={queueExpanded ? "true" : "false"} style={queueHeight !== null ? { height: `${queueHeight}px`, maxHeight: "none" } : undefined} aria-label={tr("批量传输", "Transfer queue")}>
        {/* 顶部拖拽条允许用户向上拉高文件传输进度与队列区域，双击恢复默认高度。 */}
        <div
          className="remote-file-queue-resizer"
          role="separator"
          aria-orientation="horizontal"
          aria-label={tr("拖动调整传输区域高度", "Resize transfer panel height")}
          title={tr("向上拖动可增高传输区，双击恢复默认", "Drag up to enlarge transfer panel; double-click to reset")}
          onPointerDown={startQueueResize}
          onDoubleClick={() => setQueueHeight(null)}
        />
        <div className="transfer-log-head">
          <div className="file-tooltip-anchor">
            <button type="button" className="file-footer-pill" onClick={() => { if (queueView.length > 0) setQueueExpanded(value => !value); }}>
              <strong>{tr("传输任务", "Transfers")} · {completedCount} / {queueView.length}</strong>
              {queueView.length > 0 && (queueExpanded ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronUp size={14} aria-hidden="true" />)}
            </button>
            <span role="tooltip" className="file-tooltip-card is-top">
              {queueView.length === 0
                ? tr("暂无传输任务，拖放文件或右键即可上传/下载", "No transfers. Drag files or right-click to upload or download.")
                : tr(`已完成 ${completedCount} / 共 ${queueView.length} 项传输任务`, `${completedCount} of ${queueView.length} transfers completed`)}
            </span>
          </div>
          {queueView.length > 0 && <div className="remote-file-actions">
            <button className="outline" disabled={!active} onClick={() => { queuePaused.current = true; const item = transfer.current; if (item?.state === "running") item.stop = "pause"; if (item) showTransfer(item); }}>{tr("全部暂停", "Pause all")}</button>
            <button className="outline" disabled={!enabled || !active} onClick={() => { queuePaused.current = false; for (const item of queue.current) if (item.state === "paused" && !item.task) { item.stop = null; item.state = "queued"; } const item = transfer.current; if (item?.state === "paused" && item.task) void resume(); else void drain(); }}>{tr("全部继续", "Resume all")}</button>
            <button className="outline" disabled={!active} onClick={() => { queuePaused.current = true; for (const item of queue.current) { if (item.state === "queued" || ["paused", "failed"].includes(item.state) && !item.task) item.state = "cancelled"; } void cancel(); }}>{tr("全部取消", "Cancel all")}</button>
          </div>}
        </div>
        <progress className="transfer-queue-progress" aria-label={tr("批量传输进度", "Batch transfer progress")} value={completedCount} max={queueView.length || 1} />
        {queueView.length > 0 && queueExpanded && <div className="transfer-table" role="table">
          <div className="transfer-row transfer-head" role="row"><span>{tr("名称", "Name")}</span><span>{tr("状态", "Status")}</span><span>{tr("进度", "Progress")}</span><span>{tr("大小", "Size")}</span><span>{tr("本机路径", "Local path")}</span><span aria-hidden="true">↔</span><span>{tr("远端路径", "Remote path")}</span><span>{tr("速度", "Speed")}</span><span /></div>
          {queueView.map(item => {
            const total = item.task?.total_bytes || item.file?.size || item.source?.size || 0;
            const done = item.state === "completed" ? total : item.task?.offset ?? 0;
            const pct = total > 0 ? Math.min(100, Math.round(done / total * 100)) : item.state === "completed" ? 100 : 0;
            const localPath = item.direction === "upload" ? item.file?.name || item.name : item.saved || item.destination;
            const remotePath = item.direction === "upload" ? item.destination : item.source?.path || item.destination;
            const speed = speedView[item.id] ?? 0;
            return <div className="transfer-row" role="row" key={item.id}>
              <span title={item.name}>{item.name}</span>
              <span>{transferStateLabel(item.state)}{item.error ? ` · ${item.error}` : ""}</span>
              <span className="transfer-progress" aria-label={`${pct}%`}><i style={{ width: `${pct}%` }} />{pct}%</span>
              <span>{total ? `${formatFileSize(done)}/${formatFileSize(total)}` : "—"}</span>
              <span title={localPath}>{localPath}</span>
              <span aria-label={item.direction === "upload" ? tr("上传", "Upload") : tr("下载", "Download")}>{item.direction === "upload" ? "→" : "←"}</span>
              <span title={remotePath}>{remotePath}</span>
              <span>{speed > 0 ? `${formatFileSize(speed)}/s` : "—"}</span>
              <span className="remote-file-actions">{item.state === "queued" && <><button className="icon-button" aria-label={tr("暂停", "Pause")} onClick={() => { const value = queue.current.find(value => value.id === item.id)!; value.state = "paused"; showTransfer(value); }}><Pause size={14} /></button><button className="icon-button" aria-label={tr("取消", "Cancel")} onClick={() => { const value = queue.current.find(value => value.id === item.id)!; value.state = "cancelled"; showTransfer(value); }}><X size={14} /></button></>}{item.state === "paused" && !item.task && <button className="icon-button" aria-label={tr("继续", "Resume")} onClick={() => { const value = queue.current.find(value => value.id === item.id)!; value.state = "queued"; showTransfer(value); void drain(); }}><Play size={14} /></button>}{["paused", "failed"].includes(item.state) && !item.task && <button className="icon-button" aria-label={tr("取消", "Cancel")} onClick={() => { const value = queue.current.find(value => value.id === item.id)!; value.state = "cancelled"; showTransfer(value); void drain(); }}><X size={14} /></button>}</span>
            </div>;
          })}
        </div>}
      </section>
    </footer>
    {contextMenu && <div ref={menuRef} className="file-context-menu" role="menu" aria-label={tr("文件操作", "File actions")} style={{ left: contextMenu.x, top: contextMenu.y }} onKeyDown={event => {
      if (event.key === "Tab") setContextMenu(null);
      if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
        event.preventDefault(); const buttons = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"));
        const current = buttons.indexOf(document.activeElement as HTMLButtonElement);
        buttons[event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1 : (current + (event.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length]?.focus();
      }
    }}>
      {contextMenu.entry && <>
        <button role="menuitem" disabled={!enabled || (!contextMenu.entry.is_dir && !canStart)} onClick={() => { const { side, entry } = contextMenu; setContextMenu(null); menuTrigger.current?.focus(); if (entry) openEntry(side, entry); }}><FolderOpen size={15} aria-hidden="true" />{contextMenu.entry.is_dir ? tr("打开文件夹", "Open folder") : contextMenu.side === "remote" ? tr("下载并打开", "Download and open") : tr("打开", "Open")}</button>
        <button role="menuitem" disabled={!canStart} onClick={() => {
          const { side } = contextMenu;
          setContextMenu(null); menuTrigger.current?.focus(); void start(side, menuTargets);
        }}>{contextMenu.side === "local" ? <Upload size={15} aria-hidden="true" /> : <Download size={15} aria-hidden="true" />}{menuTargets.length > 1
          ? (contextMenu.side === "local" ? tr(`上传所选 ${menuTargets.length} 项到远端`, `Upload ${menuTargets.length} selected`) : tr(`下载所选 ${menuTargets.length} 项到本机`, `Download ${menuTargets.length} selected`))
          : (contextMenu.side === "local" ? tr("上传到远端当前目录", "Upload to remote folder") : tr("下载到本机当前目录", "Download to local folder"))}</button>
        <div className="file-context-divider" role="separator" />
      </>}
      <button role="menuitem" disabled={!canStart} onClick={() => { const { side } = contextMenu; setContextMenu(null); editEntry(side, "mkfile"); }}><FilePlus size={15} aria-hidden="true" />{tr("新建文件", "New file")}</button>
      <button role="menuitem" disabled={!canStart} onClick={() => { const { side } = contextMenu; setContextMenu(null); editEntry(side, "mkdir"); }}><FolderPlus size={15} aria-hidden="true" />{tr("新建文件夹", "New folder")}</button>
      <button role="menuitem" disabled={!canStart} onClick={() => { const { side } = contextMenu; setContextMenu(null); editEntry(side, "batch_mkdir"); }}><FolderTree size={15} aria-hidden="true" />{tr("批量创建目录…", "Batch create folders…")}</button>
      <div className="file-context-divider" role="separator" />
      {contextMenu.entry ? <>
        <button role="menuitem" disabled={!canStart || menuTargets.length > 1} onClick={() => { const { side, entry } = contextMenu; setContextMenu(null); editEntry(side, "rename", entry); }}><Pencil size={15} aria-hidden="true" />{tr("重命名", "Rename")}<kbd className="menu-shortcut">F2</kbd></button>
        <button role="menuitem" onClick={() => { const target = contextMenu.entry!; setContextMenu(null); menuTrigger.current?.focus(); void copyText(target.name, "已复制名称", "Copied name"); }}><ClipboardCopy size={15} aria-hidden="true" />{tr("复制名称", "Copy name")}</button>
        <button role="menuitem" onClick={() => { const { side, entry } = contextMenu; const label = side === "local" ? workspace?.label || tr("本机目录", "Local folder") : tr("用户目录", "Home"); setContextMenu(null); menuTrigger.current?.focus(); void copyText(`${label}${entry!.path.slice(ROOT.length)}`, "已复制路径", "Copied path"); }}><ClipboardCopy size={15} aria-hidden="true" />{tr("复制路径", "Copy path")}</button>
        <button role="menuitem" className="is-danger" disabled={!canStart} onClick={() => { const { side, entry } = contextMenu; setContextMenu(null); editEntry(side, "delete", entry, menuTargets); }}><Trash2 size={15} aria-hidden="true" />{menuTargets.length > 1 ? tr(`删除所选 (${menuTargets.length})…`, `Delete selected (${menuTargets.length})…`) : tr("删除…", "Delete…")}</button>
      </> : <>
        <button role="menuitem" disabled={!enabled || (contextMenu.side === "local" && !workspace) || panes[contextMenu.side].loading || panes[contextMenu.side].path === ROOT} onClick={() => { const { side } = contextMenu; const current = panes[side].path; setContextMenu(null); menuTrigger.current?.focus(); void refresh(side, current.slice(0, current.lastIndexOf("/"))); }}><ArrowLeft size={15} aria-hidden="true" />{tr("上级目录", "Parent folder")}</button>
        <button role="menuitem" onClick={() => { const { side } = contextMenu; setContextMenu(null); menuTrigger.current?.focus(); void copyText(menuDisplayPath(side), "已复制路径", "Copied path"); }}><ClipboardCopy size={15} aria-hidden="true" />{tr("复制当前路径", "Copy current path")}</button>
      </>}
      <div className="file-context-divider" role="separator" />
      {/* 使用 tr 包装快捷键展示文本，避免 verify-desktop-i18n.mjs 误报未翻译的英文 JSX 字面量。 */}
      <button role="menuitem" disabled={!enabled || (contextMenu.side === "local" && !workspace) || panes[contextMenu.side].entries.length === 0 || Boolean(active)} onClick={() => { const { side } = contextMenu; setContextMenu(null); setPane(side, { selected: panes[side].entries.map(item => item.path) }); }}><CheckSquare size={15} aria-hidden="true" />{tr("全选", "Select all")}<kbd className="menu-shortcut">{tr("Ctrl+A", "Ctrl+A")}</kbd></button>
      {panes[contextMenu.side].selected.length > 0 && <button role="menuitem" disabled={Boolean(active)} onClick={() => { const { side } = contextMenu; setContextMenu(null); setPane(side, { selected: [] }); }}><Square size={15} aria-hidden="true" />{tr("取消选择", "Clear selection")}</button>}
      <button role="menuitem" disabled={!enabled || (contextMenu.side === "local" && !workspace) || panes[contextMenu.side].loading} onClick={() => { const { side } = contextMenu; setContextMenu(null); menuTrigger.current?.focus(); void refresh(side); }}><RefreshCw size={15} aria-hidden="true" />{tr("刷新", "Refresh")}</button>
    </div>}
  </div>;
}
