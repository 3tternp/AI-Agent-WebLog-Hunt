#!/usr/bin/env python3
"""Desktop front end for ai_agent_weblog_hunt.py (Vairav advisory VTS-SA-2026-1214-AIAGENTIC).

Run:  python3 hunt_gui.py        (Python 3.9+, standard library only; needs tkinter)

It runs the same analysis as the command-line script, in the same folder, and only shows its results.
Logs are only read. Files are written only if you choose a report folder.
Finding severity and analysis completeness are shown separately: always read the completeness banner.
"""
import io
import json
import os
import queue
import sys
import threading
import contextlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ai_agent_weblog_hunt as hunt  # noqa: E402

BLUE = '#0070C0'
NAVY = '#0B2A5B'


def build_args(paths, since='', exclude='', trusted='', out_dir=''):
    """Turn the form values into script arguments. Raises ValueError with a readable message."""
    paths = [p for p in paths if p and p.strip()]
    if not paths:
        raise ValueError('Choose at least one log file or folder.')
    for p in paths:
        if not os.path.exists(p):
            raise ValueError('Path not found: %s' % p)
    args = list(paths)
    since = since.strip()
    if since:
        import datetime as dt
        try:
            dt.datetime.strptime(since, '%Y-%m-%d')
        except ValueError:
            raise ValueError('Start date must look like 2026-07-01 (YYYY-MM-DD).')
        args += ['--since', since]
    for flag, text in (('--exclude', exclude), ('--trusted-proxy', trusted)):
        for item in text.replace(',', ' ').split():
            args += [flag, item]
    if out_dir.strip():
        args += ['--out-dir', out_dir.strip()]
    return args


def run_analysis(args):
    """Run the script with --json and return (report dict, exit code). The script is not modified or re-implemented."""
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = hunt.run(list(args) + ['--json'])
        except SystemExit as e:   # argparse errors
            raise ValueError((err.getvalue() or 'The script rejected the options.').strip().splitlines()[-1]) from e
    text = buf.getvalue().strip()
    if not text:
        raise ValueError((err.getvalue() or 'No result was produced.').strip())
    return json.loads(text), code


def summary_lines(report):
    c = report.get('coverage', {})
    tc = c.get('time_covered_utc') or ['-', '-']
    return [
        'Completeness: %s   |   Exit code %s (severity only)' % (report.get('completeness'), report.get('exit_code')),
        'Verdict: %s' % report.get('verdict'),
        'Files read %s of %s (skipped %s, with errors %s)   Records %s parsed of %s (rejected %s)' % (
            c.get('files_read'), c.get('files_discovered'), c.get('files_skipped'), c.get('files_with_errors'),
            c.get('records_parsed'), c.get('records_total'), c.get('records_rejected')),
        'Time covered (UTC): %s to %s   Formats: %s' % (tc[0], tc[-1], ', '.join(c.get('formats') or []) or '-'),
    ] + ['Problem: %s' % p for p in c.get('problems', [])]


def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    root = tk.Tk()
    root.title('AI-Agent-WebLog-Hunt %s - Vairav' % hunt.VERSION)
    root.geometry('1000x720')
    root.minsize(820, 560)
    style = ttk.Style(root)
    style.configure('Head.TLabel', font=('Segoe UI', 15, 'bold'), foreground=NAVY)
    style.configure('Run.TButton', font=('Segoe UI', 10, 'bold'))

    ttk.Label(root, text='AI-Agent-WebLog-Hunt', style='Head.TLabel').pack(anchor='w', padx=12, pady=(10, 0))
    ttk.Label(root, text='Read-only hunt for automated and agentic-tool patterns in web and WAF logs. '
                         'Findings are leads for review, not proof.', foreground='#444').pack(anchor='w', padx=12)

    form = ttk.LabelFrame(root, text=' Logs and options ')
    form.pack(fill='x', padx=12, pady=8)
    form.columnconfigure(1, weight=1)
    paths = []
    path_var = tk.StringVar(value='(no log selected)')
    since_v, excl_v, prox_v, out_v = tk.StringVar(), tk.StringVar(), tk.StringVar(), tk.StringVar()

    def add_files():
        for p in filedialog.askopenfilenames(title='Choose log files'):
            if p not in paths:
                paths.append(p)
        refresh()

    def add_folder():
        p = filedialog.askdirectory(title='Choose a folder of logs')
        if p and p not in paths:
            paths.append(p)
        refresh()

    def clear():
        paths.clear()
        refresh()

    def refresh():
        path_var.set('; '.join(paths) if paths else '(no log selected)')

    ttk.Button(form, text='Add log files...', command=add_files).grid(row=0, column=0, padx=6, pady=4, sticky='w')
    ttk.Button(form, text='Add folder...', command=add_folder).grid(row=0, column=1, padx=6, sticky='w')
    ttk.Button(form, text='Clear', command=clear).grid(row=0, column=2, padx=6, sticky='e')
    ttk.Label(form, textvariable=path_var, wraplength=900, foreground='#444').grid(row=1, column=0, columnspan=3, padx=6, sticky='w')
    rows = [('Start date (YYYY-MM-DD, optional)', since_v), ('Exclude your own scanners (IP or CIDR, space separated)', excl_v),
            ('Trusted proxies / load balancers (enables X-Forwarded-For)', prox_v)]
    for i, (lab, var) in enumerate(rows, start=2):
        ttk.Label(form, text=lab).grid(row=i, column=0, padx=6, pady=2, sticky='w')
        ttk.Entry(form, textvariable=var).grid(row=i, column=1, columnspan=2, padx=6, sticky='ew')
    ttk.Label(form, text='Save report folder (optional)').grid(row=5, column=0, padx=6, pady=2, sticky='w')
    ttk.Entry(form, textvariable=out_v).grid(row=5, column=1, padx=6, sticky='ew')
    ttk.Button(form, text='Browse...', command=lambda: out_v.set(filedialog.askdirectory() or out_v.get())).grid(row=5, column=2, padx=6)

    bar = ttk.Frame(root)
    bar.pack(fill='x', padx=12)
    banner = tk.Label(root, text='Not run yet. Choose logs and press Run.', anchor='w', bg='#E8EEF7', fg=NAVY,
                      font=('Segoe UI', 10, 'bold'), padx=10, pady=6)
    banner.pack(fill='x', padx=12, pady=(6, 0))
    info = tk.Text(root, height=6, wrap='word', bg='#F7F9FC', relief='flat')
    info.pack(fill='x', padx=12, pady=(4, 4))
    info.configure(state='disabled')

    cols = ('level', 'ip', 'requests', 'blocked', 'first', 'last', 'checks')
    tree = ttk.Treeview(root, columns=cols, show='headings', height=9)
    for c, w in zip(cols, (70, 130, 80, 70, 150, 150, 300)):
        tree.heading(c, text=c.capitalize())
        tree.column(c, width=w, anchor='w')
    tree.tag_configure('high', foreground='#B00020')
    tree.tag_configure('review', foreground='#9A6700')
    tree.pack(fill='both', expand=True, padx=12, pady=4)
    detail = tk.Text(root, height=7, wrap='word', bg='#FFFFFF')
    detail.pack(fill='x', padx=12, pady=(0, 10))
    state = {'report': None, 'findings': []}

    def show_detail(_e=None):
        sel = tree.selection()
        if not sel:
            return
        f = state['findings'][int(sel[0])]
        detail.configure(state='normal')
        detail.delete('1.0', 'end')
        detail.insert('end', 'Client %s (%s requests)\n' % (f['ip'], f['requests']))
        for r in f['reasons']:
            detail.insert('end', '  [%s] %s: %s\n' % (r['level'], r['check'], r['detail']))
        for s in f.get('samples', [])[:5]:
            detail.insert('end', '  %s %s %s%s -> %s\n' % (s['time'], s['method'], s['path'], ('?' + s['query']) if s['query'] else '', s['status']))
        detail.configure(state='disabled')

    tree.bind('<<TreeviewSelect>>', show_detail)

    def show(report, code):
        state['report'], state['findings'] = report, report.get('findings', [])
        ok = report.get('complete')
        banner.configure(text=('Analysis COMPLETE' if ok else 'Analysis INCOMPLETE: skipped or unreadable input. Findings may be only part of what the logs contain.')
                         + '   |   Exit code %s' % code,
                         bg='#E3F4E6' if ok else '#FFF0C2', fg='#14532D' if ok else '#7A4B00')
        info.configure(state='normal')
        info.delete('1.0', 'end')
        info.insert('end', '\n'.join(summary_lines(report)) + '\n')
        if code in (0,) and ok:
            info.insert('end', 'No configured pattern matched the records that were parsed. This does not show the logs or systems are clean.\n')
        info.configure(state='disabled')
        tree.delete(*tree.get_children())
        for i, f in enumerate(state['findings']):
            tree.insert('', 'end', iid=str(i), tags=(f['level'],),
                        values=(f['level'], f['ip'], f['requests'], f['blocked_responses'], f['first_seen'], f['last_seen'],
                                ', '.join(sorted({r['check'] for r in f['reasons']}))))
        run_btn.configure(state='normal', text='Run analysis')

    def fail(msg):
        run_btn.configure(state='normal', text='Run analysis')
        messagebox.showerror('Cannot run', msg)

    def run_clicked():
        try:
            args = build_args(paths, since_v.get(), excl_v.get(), prox_v.get(), out_v.get())
        except ValueError as e:
            return fail(str(e))
        run_btn.configure(state='disabled', text='Running...')
        banner.configure(text='Running...', bg='#E8EEF7', fg=NAVY)

        q = queue.Queue()

        def work():
            try:
                q.put(('ok', run_analysis(args)))
            except Exception as e:  # shown to the user, never silent
                q.put(('err', str(e)))

        def poll():
            try:
                kind, val = q.get_nowait()
            except queue.Empty:
                return root.after(100, poll)
            show(*val) if kind == 'ok' else fail(val)

        threading.Thread(target=work, daemon=True).start()
        root.after(100, poll)

    def save_json():
        if not state['report']:
            return messagebox.showinfo('Nothing to save', 'Run an analysis first.')
        p = filedialog.asksaveasfilename(defaultextension='.json', initialfile='report.json')
        if p:
            with open(p, 'w', encoding='utf-8') as fh:
                json.dump(state['report'], fh, indent=2)

    run_btn = ttk.Button(bar, text='Run analysis', style='Run.TButton', command=run_clicked)
    run_btn.pack(side='left')
    ttk.Button(bar, text='Save report as JSON...', command=save_json).pack(side='left', padx=8)
    root.mainloop()


if __name__ == '__main__':
    main()
