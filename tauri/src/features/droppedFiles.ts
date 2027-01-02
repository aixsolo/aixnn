/**
 * Shared helpers for OS drag-and-drop file/folder transfers across Remote Desktop
 * and Remote Files views.
 *
 * Limits mirror `tauri/src-tauri/src/device_files.rs` and `RemoteFiles.tsx`:
 * - 64 KiB chunks (`DROP_CHUNK_BYTES`)
 * - 2 GiB per file (`DROP_MAX_FILE_BYTES`)
 * - 8 GiB per batch (`DROP_MAX_BATCH_BYTES`)
 * - 2,000 entries and 32 directory levels
 */
export const DROP_ROOT = "/srv/aixnn";
export const DROP_CHUNK_BYTES = 64 * 1024;
export const DROP_MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024;
export const DROP_MAX_BATCH_BYTES = 8 * 1024 ** 3;
export const DROP_MAX_ENTRIES = 2000;
export const DROP_MAX_DEPTH = 32;

const RESERVED_WINDOWS_NAMES = new Set([
  "CON", "CONIN$", "CONOUT$", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

export type DroppedItem =
  | { kind: "dir"; relativePath: string; name: string }
  | { kind: "file"; relativePath: string; name: string; file: File };

// Local structural typings for non-standard `webkitGetAsEntry()` APIs so `tsc --noEmit`
// stays clean across TS DOM lib versions and Node test mocks.
type WebkitEntry = {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  file?: (success: (file: File) => void, error?: (err: unknown) => void) => void;
  createReader?: () => {
    readEntries: (success: (entries: WebkitEntry[]) => void, error?: (err: unknown) => void) => void;
  };
};

type MinimalDataTransferItem = {
  webkitGetAsEntry?: () => WebkitEntry | null;
  getAsFile?: () => File | null;
};

type MinimalDataTransfer = {
  types?: ArrayLike<string>;
  files?: ArrayLike<File>;
  items?: ArrayLike<MinimalDataTransferItem>;
  getData?: (format: string) => string;
};

/** Validates a single path segment against server-side `valid_name` rules. */
export function isSafeTransferName(value: string): boolean {
  if (!value || value.length > 255 || value === "." || value === "..") return false;
  if (value.startsWith(".aixnn-") || value.endsWith(".") || value.endsWith(" ")) return false;
  if (/[\x00-\x1f/\\:<>"|?*]/.test(value)) return false;
  const stem = value.split(".")[0].trimEnd().toUpperCase();
  return !RESERVED_WINDOWS_NAMES.has(stem);
}

/**
 * Returns true only for external OS file drags, explicitly ignoring in-app dual-pane
 * drags carrying `internalMime` (e.g. `FILE_DRAG_MIME`).
 */
export function hasExternalFileDrag(
  dataTransfer: MinimalDataTransfer | null | undefined,
  internalMime?: string,
): boolean {
  if (!dataTransfer) return false;
  const types = Array.from(dataTransfer.types ?? []);
  if (internalMime && types.includes(internalMime)) return false;
  if (internalMime && typeof dataTransfer.getData === "function") {
    try {
      if (dataTransfer.getData(internalMime)) return false;
    } catch {
      // Some browsers restrict `getData()` during `dragover`.
    }
  }
  return types.includes("Files") || (dataTransfer.files?.length ?? 0) > 0;
}

function readEntryFile(entry: WebkitEntry): Promise<File> {
  return new Promise((resolve, reject) => {
    if (typeof entry.file !== "function") {
      reject(new Error("Dropped file entry cannot be read"));
      return;
    }
    entry.file(resolve, err => reject(err ?? new Error("Failed to read dropped file")));
  });
}

// Per spec, `readEntries()` may return entries in chunks (e.g. 100 at a time in Chromium/WebView2),
// so loop until an empty batch signals completion.
async function readAllDirectoryEntries(entry: WebkitEntry): Promise<WebkitEntry[]> {
  if (typeof entry.createReader !== "function") {
    throw new Error("Dropped folder entry cannot be read");
  }
  const reader = entry.createReader();
  const collected: WebkitEntry[] = [];
  while (true) {
    const batch = await new Promise<WebkitEntry[]>((resolve, reject) => {
      reader.readEntries(resolve, err => reject(err ?? new Error("Failed to read dropped folder")));
    });
    if (!batch.length) break;
    collected.push(...batch);
    if (collected.length > DROP_MAX_ENTRIES) {
      throw new Error("A batch supports at most 2,000 entries and 32 folder levels");
    }
  }
  return collected;
}

/** Checks synchronously whether a drop event contains at least one directory entry. */
export function hasDroppedDirectoryEntry(dataTransfer: MinimalDataTransfer | null | undefined): boolean {
  if (!dataTransfer?.items) return false;
  return Array.from(dataTransfer.items).some(item => {
    if (typeof item.webkitGetAsEntry !== "function") return false;
    try {
      return Boolean(item.webkitGetAsEntry()?.isDirectory);
    } catch {
      return false;
    }
  });
}

/**
 * Extracts dropped OS files and directories in parent-first order.
 * Prefers `webkitGetAsEntry()` so folders can be uploaded recursively, and falls back
 * to `dataTransfer.files` when entry APIs are unavailable.
 */
export async function readDroppedItems(
  dataTransfer: MinimalDataTransfer,
): Promise<{ items: DroppedItem[]; totalBytes: number }> {
  const items: DroppedItem[] = [];
  let totalBytes = 0;

  const pushFile = (file: File, relativePath: string, name: string) => {
    if (!isSafeTransferName(name)) {
      throw new Error("Unsafe file name");
    }
    if (!Number.isSafeInteger(file.size) || file.size < 0 || file.size > DROP_MAX_FILE_BYTES) {
      throw new Error("Each file can be up to 2 GiB");
    }
    totalBytes += file.size;
    if (totalBytes > DROP_MAX_BATCH_BYTES) {
      throw new Error("A batch can contain up to 8 GiB");
    }
    if (items.length >= DROP_MAX_ENTRIES) {
      throw new Error("A batch supports at most 2,000 entries and 32 folder levels");
    }
    items.push({ kind: "file", relativePath, name, file });
  };

  const visitEntry = async (entry: WebkitEntry, parentRel: string, depth: number): Promise<void> => {
    if (depth > DROP_MAX_DEPTH || items.length >= DROP_MAX_ENTRIES) {
      throw new Error("A batch supports at most 2,000 entries and 32 folder levels");
    }
    if (!isSafeTransferName(entry.name)) {
      throw new Error("Unsafe file name");
    }
    const relPath = parentRel ? `${parentRel}/${entry.name}` : entry.name;
    if (entry.isDirectory) {
      // Emit parent directory before children so remote `mkdir` runs first.
      items.push({ kind: "dir", relativePath: relPath, name: entry.name });
      const children = await readAllDirectoryEntries(entry);
      for (const child of children) {
        await visitEntry(child, relPath, depth + 1);
      }
      return;
    }
    if (entry.isFile) {
      const file = await readEntryFile(entry);
      pushFile(file, relPath, entry.name);
    }
  };

  const dtItems = dataTransfer.items ? Array.from(dataTransfer.items) : [];
  const entries: WebkitEntry[] = [];
  let usedEntryApi = false;
  for (const item of dtItems) {
    if (typeof item.webkitGetAsEntry === "function") {
      usedEntryApi = true;
      const entry = item.webkitGetAsEntry();
      if (entry) entries.push(entry);
    }
  }

  if (usedEntryApi && entries.length > 0) {
    for (const entry of entries) {
      await visitEntry(entry, "", 0);
    }
    return { items, totalBytes };
  }

  const files = Array.from(dataTransfer.files ?? []);
  for (const file of files) {
    pushFile(file, file.name, file.name);
  }
  return { items, totalBytes };
}

/**
 * Chooses the default destination directory when dropping files onto a remote desktop:
 * desktop targets prefer `~/Desktop` (case-insensitive match); mobile or hosts without
 * a Desktop folder fall back to the shared root `~` (`/srv/aixnn`).
 */
export function resolveDropTargetDir(
  rootEntries: ReadonlyArray<{ name: string; is_dir: boolean }>,
  targetOs?: string | null,
): { remotePath: string; displayLabel: string } {
  const os = (targetOs ?? "").toLowerCase();
  if (os !== "android" && os !== "ios") {
    const desktop = rootEntries.find(entry => entry.is_dir && entry.name.toLowerCase() === "desktop");
    if (desktop) {
      return {
        remotePath: `${DROP_ROOT}/${desktop.name}`,
        displayLabel: `~/${desktop.name}`,
      };
    }
  }
  return {
    remotePath: DROP_ROOT,
    displayLabel: "~",
  };
}

/**
 * Deduplicates a file or folder name against an existing name set by appending ` (N)`
 * before the extension (preserving dotfiles such as `.env` as extension-less).
 */
export function deduplicateName(name: string, existing: ReadonlySet<string>): string {
  if (!existing.has(name)) return name;
  const dot = name.lastIndexOf(".");
  const hasExt = dot > 0;
  const stem = hasExt ? name.slice(0, dot) : name;
  const ext = hasExt ? name.slice(dot) : "";
  for (let index = 1; index <= 10_000; index += 1) {
    const suffix = ` (${index})${ext}`;
    const maxStemLen = Math.max(1, 255 - suffix.length);
    const candidate = `${stem.slice(0, maxStemLen)}${suffix}`;
    if (!existing.has(candidate)) return candidate;
  }
  throw new Error("Too many duplicate file names in destination");
}

/**
 * Deduplicates top-level dropped names against existing remote names (and against
 * duplicates inside the same batch) while rewriting descendant relative paths when a
 * top-level directory is renamed.
 */
export function applyTopLevelDeduplication(
  items: DroppedItem[],
  existingNames: ReadonlySet<string>,
): DroppedItem[] {
  const used = new Set(existingNames);
  const renamedTopDirs = new Map<string, string>();
  return items.map(item => {
    const slash = item.relativePath.indexOf("/");
    if (slash === -1) {
      const nextName = deduplicateName(item.name, used);
      used.add(nextName);
      if (item.kind === "dir" && nextName !== item.name) {
        renamedTopDirs.set(item.relativePath, nextName);
      }
      return { ...item, name: nextName, relativePath: nextName };
    }
    const top = item.relativePath.slice(0, slash);
    const renamed = renamedTopDirs.get(top);
    if (!renamed) return item;
    return { ...item, relativePath: `${renamed}${item.relativePath.slice(slash)}` };
  });
}

export function formatDropSize(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 ** 2) return `${(size / 1024).toFixed(1)} KiB`;
  if (size < 1024 ** 3) return `${(size / 1024 ** 2).toFixed(1)} MiB`;
  return `${(size / 1024 ** 3).toFixed(2)} GiB`;
}
