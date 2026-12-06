// Photo fields (an ID card's front and back, a passport page) as cards shaped like the card itself.
// The editor's card takes a picture (click or drop); the detail view's shows it once revealed.
import { useRef, useState } from "react";
import { Camera, Expand, Lock, RefreshCw, Trash2, X } from "lucide-react";

/** Longest side of a stored photo: plenty to read an ID card, and small enough to keep several. */
const MAX_SIDE = 1600;
const ACCEPT = "image/png,image/jpeg,image/webp,image/gif";

/** A picture file as a JPEG data URL no larger than MAX_SIDE (EXIF orientation applied). */
export async function shrinkPhoto(file: File): Promise<string> {
  if (!ACCEPT.split(",").includes(file.type)) throw new Error("Use a JPEG, PNG, WebP or GIF photo.");
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file, { imageOrientation: "from-image" });
  } catch {
    throw new Error("Couldn't read that picture. Try a JPEG or PNG.");
  }
  const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  const ctx = canvas.getContext("2d")!;
  ctx.fillStyle = "#fff"; // a transparent PNG gets a white card, not black
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  bitmap.close();
  return canvas.toDataURL("image/jpeg", 0.85);
}

/** The editor's photo card: empty, it asks for a picture; filled, it shows it with Replace / Remove. */
export function PhotoInput({ label, value, onChange }: { label: string; value: string; onChange: (dataUrl: string) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const take = async (file: File | undefined) => {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      onChange(await shrinkPhoto(file));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
    setBusy(false);
  };

  return (
    <div className="photo-slot">
      <div
        className={`photo-card${value ? " filled" : ""}${over ? " over" : ""}`}
        role="button"
        tabIndex={0}
        aria-label={value ? `${label}: replace photo` : `Add ${label} photo`}
        onClick={() => input.current?.click()}
        onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.current?.click(); } }}
        onDragOver={(e) => { if (e.dataTransfer.types.includes("Files")) { e.preventDefault(); setOver(true); } }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); take(e.dataTransfer.files[0]); }}
      >
        {value ? (
          <>
            <img src={value} alt={label} />
            <div className="photo-card-actions">
              <button type="button" className="photo-card-btn" title="Replace" aria-label="Replace photo"
                onClick={(e) => { e.stopPropagation(); input.current?.click(); }}><RefreshCw size={14} /></button>
              <button type="button" className="photo-card-btn danger" title="Remove" aria-label="Remove photo"
                onClick={(e) => { e.stopPropagation(); onChange(""); }}><Trash2 size={14} /></button>
            </div>
          </>
        ) : (
          <div className="photo-card-empty">
            <Camera size={26} />
            <strong>{busy ? "Adding…" : "Add photo"}</strong>
            <small>Click or drop a photo</small>
          </div>
        )}
      </div>
      <span className="photo-label">{label}</span>
      {error && <span className="photo-error">{error}</span>}
      <input ref={input} type="file" accept={ACCEPT} hidden onChange={(e) => { take(e.target.files?.[0]); e.target.value = ""; }} />
    </div>
  );
}

/** The detail view's photo card: locked until revealed, then the picture; click to see it larger. */
export function PhotoView({ label, value, onReveal }: { label: string; value: string | null; onReveal: () => void }) {
  const [large, setLarge] = useState(false);
  return (
    <div className="photo-slot">
      {value ? (
        <button type="button" className="photo-card filled" onClick={() => setLarge(true)} aria-label={`View ${label} larger`}>
          <img src={value} alt={label} />
          <span className="photo-card-zoom"><Expand size={14} /></span>
        </button>
      ) : (
        <button type="button" className="photo-card locked" onClick={onReveal} aria-label={`Show ${label}`}>
          <div className="photo-card-empty">
            <Lock size={22} />
            <strong>Show</strong>
          </div>
        </button>
      )}
      <span className="photo-label">{label}</span>
      {large && value && (
        <div className="file-lightbox" onMouseDown={(e) => e.target === e.currentTarget && setLarge(false)}>
          <button className="file-lightbox-close icon-button" onClick={() => setLarge(false)} aria-label="Close"><X size={20} /></button>
          <img src={value} alt={label} />
        </div>
      )}
    </div>
  );
}

/** Photo fields by document: "Driver's license or ID (front)" and "(back)" share one row, side by
 *  side, titled "Driver's license or ID"; a document with one photo gets a row of its own. */
export function photoRows<F extends { id: string; label: string }>(fields: F[]): { title: string; items: { field: F; label: string }[] }[] {
  const rows: { title: string; items: { field: F; label: string }[] }[] = [];
  for (const field of fields) {
    const m = /^(.*?)\s*\(([^)]+)\)$/.exec(field.label);
    const title = m ? m[1] : field.label;
    const side = m ? m[2].charAt(0).toUpperCase() + m[2].slice(1) : "Photo";
    const row = rows.find((r) => r.title === title);
    if (row) row.items.push({ field, label: side });
    else rows.push({ title, items: [{ field, label: side }] });
  }
  return rows;
}
