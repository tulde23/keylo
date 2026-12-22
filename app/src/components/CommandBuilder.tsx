import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, ChevronDown, Copy, X } from "lucide-react";
import { api, type Service } from "../api";
import type { Run } from "../App";
import ProgramPicker, { fileOf, ProgramGlyph } from "./ProgramPicker";
import { useToast } from "./ui";
import Select from "./Select";

/**
 * Quotes a word for the command line when it has spaces or quotes (works in PowerShell, cmd, bash, zsh).
 * Backslashes are doubled only where they come before a quote or the closing quote, so a Windows path
 * keeps its single backslashes and a trailing one can't swallow the closing quote.
 */
const quote = (v: string) =>
  /[\s"]/.test(v) ? `"${v.replace(/(\\*)("|$)/g, (_, slashes: string, q: string) => slashes + slashes + (q ? '\\"' : ""))}"` : v;
const VARIABLE = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** A program's name as command rules see it: the file name, without .exe. */
const programName = (p: string) => (p.split(/[\\/]/).pop() ?? p).replace(/\.exe$/i, "").toLowerCase();

/** A one-click starting point: fills the builder, where it can still be changed. */
export interface CommandPreset { label: string; program: string; args: string; field?: string; variable?: string }

/**
 * Build a command: pick the program (an installed app or any program file, with the same picker as
 * Add an app; a known service's tool; or type its name),
 * which field goes in and under what variable, and any arguments, then copy a complete `keylo run`
 * line. Only names go into it, never a value. Warns when the secret's command rules would refuse it.
 */
export default function CommandBuilder({ reference, hints, fields, defaultVariable, binary, rules, presets = [], run, onOpenRules }: {
  /** The secret's name as commands use it (with @env for a linked environment). */
  reference: string;
  /** Words that suggest its programs: its name, folder, type. */
  hints: string[];
  /** Its fields that can go in (secret and plain); the main one first. Empty: just its value. */
  fields: { id: string; label: string; main: boolean }[];
  defaultVariable: string;
  /** A binary value goes in as a file, not a variable. */
  binary: boolean;
  /** Its command rules (own and from its folders); empty when any command may use it. */
  rules: string[];
  /** Starting points for this kind of secret (a database's client, gh). */
  presets?: CommandPreset[];
  run: Run;
  onOpenRules?: () => void;
}) {
  const toast = useToast();
  const main = fields.find((f) => f.main)?.id ?? "";
  const [field, setField] = useState(main);
  const varFor = (f: string) => (binary ? `${defaultVariable}_FILE` : !f || f === main ? defaultVariable
    : `${defaultVariable.replace(/_(PASSWORD|KEY|TOKEN)$/, "")}_${f.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`);
  const [variable, setVariable] = useState(varFor(main));
  const [program, setProgram] = useState("");
  /** A program file chosen in the picker (its full path); null when the name is typed. */
  const [picked, setPicked] = useState<string | null>(null);
  const [args, setArgs] = useState("");
  const [picking, setPicking] = useState(false);
  const [services, setServices] = useState<Service[]>([]);

  useEffect(() => {
    let live = true;
    api.suggestServices(hints.filter(Boolean)).then((s) => { if (live) setServices(s.filter((x) => x.commands?.length)); }).catch(() => {});
    return () => { live = false; };
  }, [hints.join("|")]); // eslint-disable-line react-hooks/exhaustive-deps
  // The known tools for this secret's service ("aws" for an AWS key), as one-click choices.
  const tools = useMemo(() => [...new Set(services.flatMap((s) => s.commands ?? []))].slice(0, 4), [services]);

  const choose = (path: string | null, name: string) => { setPicked(path); setProgram(name); setPicking(false); };
  // A picked program file goes by its full path; a typed one by its name (found on PATH).
  const programWord = picked ? quote(picked) : program.trim();

  const ref = quote(field && field !== main ? `${reference}:${field}` : reference);
  const varOk = VARIABLE.test(variable);
  const give = `${binary ? "--file" : "--env"} ${variable}=${ref}`;
  // No program yet: a check that it arrives (Keylo resolves it as a run would and reports only its
  // length, never any of it), so there's always something useful to copy.
  const command = !varOk ? null
    : programWord ? `keylo run ${give} -- ${programWord}${args.trim() ? ` ${args.trim()}` : ""}`
    : `keylo run --check ${give}`;
  const usePreset = (p: CommandPreset) => {
    setPicked(null); setProgram(p.program); setArgs(p.args); setPicking(false);
    const f = p.field && fields.some((x) => x.id === p.field) ? p.field : main;
    setField(f); setVariable(p.variable ?? varFor(f));
  };

  // Command rules: a program name with optional leading arguments ("git push"), matched word by word.
  const words = [programName(picked ?? program.trim()), ...args.trim().toLowerCase().split(/\s+/)].filter(Boolean);
  const refused = rules.length > 0 && !!program.trim()
    && !rules.some((r) => r.toLowerCase().split(/\s+/).every((w, i) => words[i] === w));

  const copy = async () => {
    if (!command) return;
    try { await navigator.clipboard.writeText(command); toast("Copied the command."); }
    catch { toast("Couldn't copy the command."); }
  };

  return (
    <div className="cmd-builder">
      <div className="cmd-grid">
        <label className="cmd-field">
          <span>Program</span>
          <span className="cmd-program">
            {picked && <ProgramGlyph path={picked} size={18} />}
            <input className="mono" value={program} placeholder="aws" spellCheck={false} autoComplete="off" title={picked ?? undefined}
              onChange={(e) => { setPicked(null); setProgram(e.target.value); }} />
            <button type="button" className="button small" aria-expanded={picking} onClick={() => setPicking((x) => !x)}>
              Pick <ChevronDown size={13} aria-hidden />
            </button>
          </span>
        </label>
        <label className="cmd-field">
          <span>Arguments <span className="muted">(optional)</span></span>
          <input className="mono" value={args} placeholder={tools[0] === "aws" ? "s3 ls" : "--version"} spellCheck={false} autoComplete="off"
            onChange={(e) => setArgs(e.target.value)} />
        </label>
        {fields.length > 1 && !binary && (
          <label className="cmd-field">
            <span>Which field</span>
            <Select value={field} onChange={(v) => { setField(v); setVariable(varFor(v)); }} ariaLabel="Field"
              options={fields.map((f) => ({ value: f.id, label: `${f.label}${f.main ? " (main)" : ""}` }))} />
          </label>
        )}
        <label className="cmd-field">
          <span>{binary ? "Variable for the file's path" : "Environment variable"}</span>
          <input className="mono" value={variable} spellCheck={false} autoComplete="off" aria-invalid={!varOk}
            onChange={(e) => setVariable(e.target.value)} />
        </label>
      </div>
      {!varOk && <p className="cmd-warn small-text">A variable name is letters, digits and _, and doesn't start with a digit.</p>}

      {(presets.length > 0 || tools.length > 0) && !picking && (
        <div className="egress-suggest">
          {presets.map((p) => (
            <button key={p.label} type="button" className="svc-chip" onClick={() => usePreset(p)}>{p.label}</button>
          ))}
          {tools.filter((t) => !presets.some((p) => p.program === t)).map((t) => (
            <button key={t} type="button" className="svc-chip" onClick={() => choose(null, t)}>Use {t}</button>
          ))}
        </div>
      )}

      {picking && (
        <div className="cmd-picker" role="group" aria-label="Pick a program">
          <div className="cmd-picker-head">
            <span>Pick a program</span>
            <button className="icon-button small" onClick={() => setPicking(false)} aria-label="Close"><X size={14} /></button>
          </div>
          {tools.length > 0 && (
            <div className="egress-suggest">
              {tools.map((t) => <button key={t} type="button" className="svc-chip" onClick={() => choose(null, t)}>Use {t}</button>)}
            </div>
          )}
          <ProgramPicker program={picked ?? ""} run={run}
            onChoose={(path, name) => choose(path, name ?? fileOf(path).replace(/\.(exe|cmd|bat)$/i, ""))} />
        </div>
      )}

      <div className="code-line cmd-out">
        {command ? <code>{command}</code> : <code className="muted">Fix the variable name to build the command.</code>}
        <button className="icon-button small" aria-label="Copy the command" title="Copy" disabled={!command} onClick={copy}><Copy size={14} /></button>
      </div>
      {!programWord && varOk && (
        <p className="muted small-text cmd-note">No program yet: this checks that the value arrives, and shows only its length. Pick a program to use it.</p>
      )}
      {refused && (
        <p className="cmd-warn small-text">
          <AlertTriangle size={13} aria-hidden /> Its command rules don't list <code>{words[0]}</code>, so Keylo will refuse this command.
          {onOpenRules && <> <button type="button" className="linklike" onClick={onOpenRules}>Open Rules</button> to allow it.</>}
        </p>
      )}
    </div>
  );
}
