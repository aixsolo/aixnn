import { useEffect, useRef, useState, type DragEvent as ReactDragEvent, type ReactNode } from "react";
import { CheckCircle2, ChevronDown, ChevronUp, File as FileIcon, Folder, FolderOpen, LoaderCircle, ShieldAlert, Upload, X } from "lucide-react";
import { localizeError, tr, useI18n } from "../i18n";
import { FILE_DRAG_MIME } from "./RemoteFiles";
import {
  applyTopLevelDeduplication,
  DROP_CHUNK_BYTES,
  DROP_ROOT,
  formatDropSize,
  hasExternalFileDrag,
  readDroppedItems,
  resolveDropTargetDir,
  type DroppedItem,
} from "./droppedFiles";
import "./DesktopDropTransfer.css";

type Invoke = <T>(command: string, args?: Record<string, unknown>) => Promise<T>;
type FileProgress = { task_id: string; path: string; direction: "upload" | "download"; offset: number; total_bytes: number; completed: boolean };
type FileEntry = { name: string; path: string; is_dir: boolean; size: number; modified_ms: number | null };
type FileResponse = { request_id: string; entries: FileEntry[]; task: FileProgress | null; error: string | null };

type DropQueueItem = {
  id: string;
  kind: "dir" | "file";
  name: string;
  relativePath: string;
  destinationPath: string;
  file?: File;
  size: number;
  uploaded: number;
  state: "queued" | "running" | "completed" | "failed" | "cancelled";
  error?: string;
  taskId?: string;
};

type DesktopDropOptions = {
  ctunId: string;
  deviceId: string;
  targetOs?: string | null;
  enabled: boolean;
  filesPermitted: boolean;
  invoke: Invoke;
  onOpenFiles?: () => void;
};

export function useDesktopFileDrop({
  ctunId,
  deviceId,
  targetOs,
  enabled,
  filesPermitted,
  invoke,
  onOpenFiles,
}: DesktopDropOptions): {
  dragHandlers: {
    onDragEnter?: (event: ReactDragEvent) => void;
    onDragOver?: (event: ReactDragEvent) => void;
    onDragLeave?: (event: ReactDragEvent) => void;
    onDrop?: (event: ReactDragEvent) => void;
  };
  overlay: ReactNode;
} {
  useI18n();
  const [draggingOver, setDraggingOver] = useState(false);
  const [itemsView, setItemsView] = useState<DropQueueItem[]>([]);
  const [destLabel, setDestLabel] = useState("~");
  const [expanded, setExpanded] = useState(false);
  const [cardVisible, setCardVisible] = useState(false);
  const [blockedByPermission, setBlockedByPermission] = useState(false);
  const [noticeError, setNoticeError] = useState("");
  const [speedBps, setSpeedBps] = useState(0);

  const dragDepthRef = useRef(0);
  const queueRef = useRef<DropQueueItem[]>([]);
  const drainingRef = useRef(false);
  const activeItemRef = useRef<DropQueueItem | null>(null);
  const cancelledRef = useRef(false);
  const aliveRef = useRef(true);
  const permissionRef = useRef(filesPermitted);
  permissionRef.current = filesPermitted;
  const invokeRef = useRef(invoke);
  invokeRef.current = invoke;
  const targetOsRef = useRef(targetOs);
  targetOsRef.current = targetOs;
  const ctunIdRef = useRef(ctunId);
  ctunIdRef.current = ctunId;
  const speedSampleRef = useRef<{ bytes: number; at: number }>({ bytes: 0, at: 0 });

  const syncView = () => {
    if (!aliveRef.current) return;
    setItemsView(queueRef.current.map(item => ({ ...item })));
    const totalUploaded = queueRef.current.reduce((sum, item) => sum + item.uploaded, 0);
    const now = Date.now();
    const prev = speedSampleRef.current;
    if (prev.at === 0) {
      speedSampleRef.current = { bytes: totalUploaded, at: now };
    } else if (totalUploaded > prev.bytes && now - prev.at >= 200) {
      setSpeedBps(Math.max(0, (totalUploaded - prev.bytes) / ((now - prev.at) / 1000)));
      speedSampleRef.current = { bytes: totalUploaded, at: now };
    }
  };

  const rpc = async (sessionId: string, action: Record<string, unknown>): Promise<FileResponse> => {
    if ((!aliveRef.current || !permissionRef.current) && action.op !== "cancel") {
      throw new Error("File transfer was cancelled or permission was revoked");
    }
    const response = await invokeRef.current<FileResponse>("run_remote_device_files", {
      ctunId: sessionId,
      request: { request_id: crypto.randomUUID(), ...action },
      localWorkspaceId: null,
      destinationPath: null,
      uniqueDownloadName: false,
    });
    if (response.error) throw new Error(response.error);
    return response;
  };

  const cancelActiveRemoteTask = (item: DropQueueItem | null) => {
    if (!item?.taskId) return;
    const taskId = item.taskId;
    const sessionId = ctunIdRef.current;
    item.taskId = undefined;
    void invokeRef.current("run_remote_device_files", {
      ctunId: sessionId,
      request: { request_id: crypto.randomUUID(), op: "cancel", task_id: taskId },
      localWorkspaceId: null,
      destinationPath: null,
      uniqueDownloadName: false,
    }).catch(() => {});
  };

  // Reset hover state on global drop/dragend/blur so the overlay never sticks on screen.
  useEffect(() => {
    if (typeof window === "undefined") return;
    const resetDrag = () => {
      dragDepthRef.current = 0;
      setDraggingOver(false);
    };
    window.addEventListener("drop", resetDrag);
    window.addEventListener("dragend", resetDrag);
    window.addEventListener("blur", resetDrag);
    return () => {
      window.removeEventListener("drop", resetDrag);
      window.removeEventListener("dragend", resetDrag);
      window.removeEventListener("blur", resetDrag);
    };
  }, []);

  // Cancel in-flight upload on unmount or CTUN session switch.
  useEffect(() => {
    aliveRef.current = true;
    cancelledRef.current = false;
    return () => {
      aliveRef.current = false;
      cancelledRef.current = true;
      cancelActiveRemoteTask(activeItemRef.current);
      activeItemRef.current = null;
      queueRef.current = [];
    };
  }, [ctunId]);

  // If the remote owner revokes file permission mid-transfer, cancel immediately.
  useEffect(() => {
    if (filesPermitted) return;
    if (activeItemRef.current) {
      cancelledRef.current = true;
      cancelActiveRemoteTask(activeItemRef.current);
    }
  }, [filesPermitted]);

  const drain = async () => {
    if (drainingRef.current) return;
    drainingRef.current = true;
    const sessionId = ctunIdRef.current;
    try {
      while (aliveRef.current && !cancelledRef.current) {
        const next = queueRef.current.find(item => item.state === "queued");
        if (!next) break;
        // Skip descendants if their parent directory failed to create or was cancelled.
        const failedParent = queueRef.current.find(
          item =>
            item.kind === "dir"
            && next.destinationPath.startsWith(`${item.destinationPath}/`)
            && (item.state === "failed" || item.state === "cancelled"),
        );
        if (failedParent) {
          next.state = "cancelled";
          syncView();
          continue;
        }

        activeItemRef.current = next;
        next.state = "running";
        syncView();
        try {
          if (next.kind === "dir") {
            try {
              await rpc(sessionId, { op: "mkdir", path: next.destinationPath });
            } catch (reason) {
              if (!/already exists|file exists/i.test(String(reason))) throw reason;
            }
            next.state = "completed";
          } else if (next.file) {
            const began = await rpc(sessionId, {
              op: "begin_upload",
              path: next.destinationPath,
              total_bytes: next.size,
            });
            if (!began.task) throw new Error(tr("传输任务未建立", "Transfer was not started"));
            let task = began.task;
            next.taskId = task.task_id;
            while (task.offset < task.total_bytes && aliveRef.current && !cancelledRef.current) {
              const offset = task.offset;
              const bytes = Array.from(new Uint8Array(await next.file.slice(offset, offset + DROP_CHUNK_BYTES).arrayBuffer()));
              if (!aliveRef.current || cancelledRef.current) break;
              const chunk = await rpc(sessionId, {
                op: "upload_chunk",
                task_id: task.task_id,
                offset,
                bytes,
              });
              if (!chunk.task || chunk.task.offset <= offset) {
                throw new Error(tr("传输未取得进展，请重试", "Transfer made no progress; retry to resume"));
              }
              task = chunk.task;
              next.uploaded = task.offset;
              syncView();
            }
            if (!aliveRef.current || cancelledRef.current) {
              cancelActiveRemoteTask(next);
              next.state = "cancelled";
              break;
            }
            await rpc(sessionId, { op: "finish", task_id: task.task_id });
            next.taskId = undefined;
            next.uploaded = next.size;
            next.state = "completed";
          }
        } catch (reason) {
          cancelActiveRemoteTask(next);
          if (cancelledRef.current || !aliveRef.current) {
            next.state = "cancelled";
          } else {
            next.state = "failed";
            next.error = localizeError(reason);
          }
        } finally {
          if (activeItemRef.current === next) activeItemRef.current = null;
          syncView();
        }
      }
    } finally {
      drainingRef.current = false;
      if (!aliveRef.current) return;
      if (cancelledRef.current) {
        for (const item of queueRef.current) {
          if (item.state === "queued") item.state = "cancelled";
        }
        cancelledRef.current = false;
        syncView();
      } else if (queueRef.current.some(item => item.state === "queued")) {
        void drain();
      }
    }
  };

  const handleDrop = async (event: ReactDragEvent) => {
    event.preventDefault();
    event.stopPropagation();
    dragDepthRef.current = 0;
    setDraggingOver(false);

    if (!permissionRef.current) {
      setBlockedByPermission(true);
      setNoticeError("");
      setCardVisible(true);
      return;
    }

    setBlockedByPermission(false);
    setNoticeError("");
    setCardVisible(true);

    try {
      const { items } = await readDroppedItems(event.dataTransfer);
      if (!items.length || !aliveRef.current) return;

      const sessionId = ctunIdRef.current;
      const rootResponse = await rpc(sessionId, { op: "list", path: DROP_ROOT });
      const target = resolveDropTargetDir(rootResponse.entries, targetOsRef.current);
      const targetResponse = target.remotePath === DROP_ROOT
        ? rootResponse
        : await rpc(sessionId, { op: "list", path: target.remotePath });

      const existing = new Set<string>(targetResponse.entries.map(entry => entry.name));
      // Also avoid colliding with already queued/running top-level items targeting the same directory.
      for (const queued of queueRef.current) {
        if (queued.state === "queued" || queued.state === "running") {
          const prefix = `${target.remotePath}/`;
          if (queued.destinationPath.startsWith(prefix)) {
            const rel = queued.destinationPath.slice(prefix.length);
            const top = rel.split("/")[0];
            if (top) existing.add(top);
          }
        }
      }

      const planned: DroppedItem[] = applyTopLevelDeduplication(items, existing);
      if (!aliveRef.current) return;

      // Remember target directory so clicking "打开文件传输" lands directly where files were uploaded.
      try {
        localStorage.setItem(`aixnn.files.home.v1.${deviceId}`, target.remotePath);
      } catch {
        // Storage may be unavailable in restricted WebViews.
      }
      setDestLabel(target.displayLabel);

      const newItems: DropQueueItem[] = planned.map(item => ({
        id: crypto.randomUUID(),
        kind: item.kind,
        name: item.name,
        relativePath: item.relativePath,
        destinationPath: `${target.remotePath}/${item.relativePath}`,
        file: item.kind === "file" ? item.file : undefined,
        size: item.kind === "file" ? item.file.size : 0,
        uploaded: 0,
        state: "queued",
      }));

      // If previous batch already finished, replace it cleanly; otherwise append to the live queue.
      const hasActive = queueRef.current.some(item => item.state === "queued" || item.state === "running");
      if (hasActive) {
        queueRef.current = [...queueRef.current, ...newItems];
      } else {
        queueRef.current = newItems;
        speedSampleRef.current = { bytes: 0, at: Date.now() };
        setSpeedBps(0);
      }
      cancelledRef.current = false;
      syncView();
      void drain();
    } catch (reason) {
      if (aliveRef.current) setNoticeError(localizeError(reason));
    }
  };

  const cancelAll = () => {
    cancelledRef.current = true;
    cancelActiveRemoteTask(activeItemRef.current);
    for (const item of queueRef.current) {
      if (item.state === "queued") item.state = "cancelled";
    }
    syncView();
  };

  const dismissCard = () => {
    setCardVisible(false);
    setBlockedByPermission(false);
    setNoticeError("");
    if (!queueRef.current.some(item => item.state === "queued" || item.state === "running")) {
      queueRef.current = [];
      setItemsView([]);
      setExpanded(false);
    }
  };

  const dragHandlers = enabled
    ? {
        onDragEnter: (event: ReactDragEvent) => {
          if (!hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME)) return;
          event.preventDefault();
          dragDepthRef.current += 1;
          setDraggingOver(true);
        },
        onDragOver: (event: ReactDragEvent) => {
          if (!hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME)) return;
          event.preventDefault();
          event.dataTransfer.dropEffect = permissionRef.current ? "copy" : "none";
          if (!draggingOver) setDraggingOver(true);
        },
        onDragLeave: (event: ReactDragEvent) => {
          if (!hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME)) return;
          dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
          if (dragDepthRef.current === 0) setDraggingOver(false);
        },
        onDrop: (event: ReactDragEvent) => {
          if (!hasExternalFileDrag(event.dataTransfer, FILE_DRAG_MIME)) return;
          void handleDrop(event);
        },
      }
    : {};

  const active = itemsView.some(item => item.state === "queued" || item.state === "running");
  const failedCount = itemsView.filter(item => item.state === "failed").length;
  const completedFiles = itemsView.filter(item => item.kind === "file" && item.state === "completed").length;
  const totalFiles = itemsView.filter(item => item.kind === "file").length;
  const totalBytes = itemsView.reduce((sum, item) => sum + item.size, 0);
  const uploadedBytes = itemsView.reduce((sum, item) => sum + item.uploaded, 0);
  const progressPercent = totalBytes > 0 ? Math.min(100, Math.round((uploadedBytes / totalBytes) * 100)) : (active ? 0 : 100);
  const runningItem = itemsView.find(item => item.state === "running") ?? itemsView.find(item => item.state === "queued");

  const statusText = blockedByPermission
    ? tr("无法传送文件", "File transfer unavailable")
    : active
      ? tr(`正在传送 (${completedFiles}/${Math.max(1, totalFiles)})`, `Sending (${completedFiles}/${Math.max(1, totalFiles)})`)
      : failedCount > 0
        ? tr(`传送失败 (${failedCount} 项)`, `${failedCount} failed`)
        : noticeError
          ? tr("传送未开始", "Transfer could not start")
          : tr("文件已传送", "Files sent");

  const itemStateText = (state: DropQueueItem["state"]) => ({
    queued: tr("等待中", "Queued"),
    running: tr("上传中", "Uploading"),
    completed: tr("已完成", "Done"),
    failed: tr("失败", "Failed"),
    cancelled: tr("已取消", "Cancelled"),
  })[state];

  const overlay = (
    <>
      {enabled && draggingOver && (
        <div className={`desktop-drop-overlay${filesPermitted ? "" : " is-blocked"}`} aria-live="polite">
          <div className="desktop-drop-overlay-card">
            <span className="desktop-drop-overlay-icon" aria-hidden="true">
              {filesPermitted ? <Upload size={26} /> : <ShieldAlert size={26} />}
            </span>
            <strong>
              {filesPermitted
                ? tr("松开以直接传送到远端", "Drop to send directly to remote")
                : tr("当前会话未开启文件传输权限", "File transfer is not permitted in this session")}
            </strong>
            <span>
              {filesPermitted
                ? tr("将自动上传至远端桌面（无桌面目录时保存至用户主目录）", "Uploads to remote Desktop (or Home if Desktop is unavailable)")
                : tr("请先在被控端开启文件传输权限后再试", "Ask the remote device owner to enable file transfer")}
            </span>
          </div>
        </div>
      )}
      {cardVisible && (
        <aside className="desktop-drop-card" role="status" aria-live="polite" aria-label={tr("拖放文件传送", "Drag-and-drop file transfer")}>
          <header className="desktop-drop-card-head">
            <div className="desktop-drop-card-title">
              {blockedByPermission || failedCount > 0 || noticeError
                ? <ShieldAlert size={15} className="is-err" aria-hidden="true" />
                : active
                  ? <LoaderCircle size={15} className="spin" aria-hidden="true" />
                  : <CheckCircle2 size={15} className="is-ok" aria-hidden="true" />}
              <span>{statusText}</span>
            </div>
            {!blockedByPermission && itemsView.length > 0 && (
              <span className="desktop-drop-dest" title={destLabel}>{destLabel}</span>
            )}
            {itemsView.length > 1 && (
              <button
                type="button"
                className="desktop-drop-icon-btn"
                aria-label={expanded ? tr("收起列表", "Collapse list") : tr("展开列表", "Expand list")}
                onClick={() => setExpanded(prev => !prev)}
              >
                {expanded ? <ChevronUp size={15} aria-hidden="true" /> : <ChevronDown size={15} aria-hidden="true" />}
              </button>
            )}
            <button
              type="button"
              className="desktop-drop-icon-btn"
              aria-label={tr("关闭传送卡片", "Dismiss transfer card")}
              onClick={dismissCard}
            >
              <X size={15} aria-hidden="true" />
            </button>
          </header>

          <div className="desktop-drop-card-body">
            {blockedByPermission ? (
              <p className="desktop-drop-error">
                {tr("当前会话未获文件传输授权，请打开文件传输或在被控端开启权限。", "This session does not have file transfer permission. Open Files or ask the remote device to allow it.")}
              </p>
            ) : noticeError ? (
              <p className="desktop-drop-error">{noticeError}</p>
            ) : (
              <>
                {runningItem && <p className="desktop-drop-current" title={runningItem.relativePath}>{runningItem.relativePath}</p>}
                {!runningItem && itemsView[0] && (
                  <p className="desktop-drop-current" title={itemsView[0].relativePath}>
                    {itemsView.length === 1
                      ? itemsView[0].name
                      : tr(`共 ${itemsView.length} 项`, `${itemsView.length} items`)}
                  </p>
                )}
                {totalBytes > 0 && (
                  <progress className="desktop-drop-progress" max={100} value={progressPercent} aria-label={tr("文件传送进度", "File transfer progress")} />
                )}
                <div className="desktop-drop-meta">
                  <span>{formatDropSize(uploadedBytes)} / {formatDropSize(totalBytes)}</span>
                  <span>{active && speedBps > 0 ? `${formatDropSize(speedBps)}/s` : `${progressPercent}%`}</span>
                </div>
                {itemsView.find(item => item.state === "failed" && item.error)?.error && (
                  <p className="desktop-drop-error">{itemsView.find(item => item.state === "failed" && item.error)!.error}</p>
                )}
              </>
            )}
            {expanded && itemsView.length > 0 && (
              <ul className="desktop-drop-list">
                {itemsView.map(item => (
                  <li key={item.id} className="desktop-drop-item" data-state={item.state}>
                    <span title={item.relativePath}>
                      {item.kind === "dir" ? <Folder size={13} aria-hidden="true" /> : <FileIcon size={13} aria-hidden="true" />}
                      {item.relativePath}
                    </span>
                    <span className="desktop-drop-item-status">{itemStateText(item.state)}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <footer className="desktop-drop-card-footer">
            {active && (
              <button type="button" className="outline desktop-drop-btn" onClick={cancelAll}>
                {tr("取消传送", "Cancel")}
              </button>
            )}
            {onOpenFiles && (
              <button type="button" className="outline desktop-drop-btn" onClick={onOpenFiles}>
                <FolderOpen size={13} aria-hidden="true" />
                {tr("打开文件传输", "Open Files")}
              </button>
            )}
            {!active && (
              <button type="button" className="outline desktop-drop-btn" onClick={dismissCard}>
                {tr("清除", "Clear")}
              </button>
            )}
          </footer>
        </aside>
      )}
    </>
  );

  return { dragHandlers, overlay };
}
