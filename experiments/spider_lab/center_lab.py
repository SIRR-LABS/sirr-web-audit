"""Local read-only NEXUS workstation; no network service or live acquisition."""
import argparse
from contextlib import closing
import csv
import json
from pathlib import Path
import sqlite3

import nexus_lab as n

MAX_ROWS = 1000


def search(bundle, rule='', prefix='', observed='all', status=0, after='', limit=100):
    report = n.verify(bundle)
    if (rule and rule not in report['rules'] or observed not in ('all','yes','no')
            or type(status) is not int or not (status == 0 or 100 <= status <= 599)
            or type(limit) is not int or not 1 <= limit <= MAX_ROWS
            or any(not isinstance(v,str) or len(v)>2048 for v in (prefix,after))):
        raise ValueError('Invalid filter')
    clauses = ['p.url>?']; params = [after]
    if prefix:
        clauses.append('substr(p.url,1,length(?))=?'); params.extend((prefix,prefix))
    if observed != 'all':
        clauses.append('p.observed=?'); params.append(int(observed=='yes'))
    if status:
        clauses.append('p.status=?'); params.append(status)
    if rule:
        clauses.append('EXISTS (SELECT 1 FROM issues i WHERE i.rule=? AND i.url=p.url)'); params.append(rule)
    sql = 'SELECT p.url,p.status,p.observed,p.digest FROM pages p WHERE '+' AND '.join(clauses)+' ORDER BY p.url LIMIT ?'
    with closing(n.ro(Path(bundle)/'issues.db')) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        rows = [dict(url=u,status=s,observed=bool(o),body_sha256=h) for u,s,o,h in db.execute(sql,(*params,limit+1))]
    return {'rows':rows[:limit],'next_after':rows[limit-1]['url'] if len(rows)>limit else None}


def detail(bundle,url):
    evidence = n.evidence(bundle,url)
    with closing(n.ro(Path(bundle)/'issues.db')) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        evidence['rules'] = [r for (r,) in db.execute('SELECT rule FROM issues WHERE url=? ORDER BY rule',(evidence['url'],))]
    return evidence


def export_page(path, rows, fmt):
    if fmt not in ('csv','json') or not isinstance(rows,list) or len(rows)>MAX_ROWS:
        raise ValueError('Invalid export')
    fields=('url','status','observed','body_sha256')
    if any(not isinstance(r,dict) or set(r)!=set(fields) for r in rows):
        raise ValueError('Invalid row')
    def safe(v):
        if isinstance(v,str) and (v.lstrip().startswith(('=','+','-','@')) or v.startswith(('\t','\r','\n'))): return "'"+v
        return v
    with Path(path).open('x',encoding='utf-8',newline='') as out:
        if fmt=='json': json.dump(rows,out,indent=2,allow_nan=False)
        else:
            writer=csv.DictWriter(out,fieldnames=fields); writer.writeheader()
            writer.writerows({k:safe(v) for k,v in r.items()} for r in rows)


class Center:
    def __init__(self, root, bundle):
        import tkinter as tk
        from tkinter import ttk
        self.root=root; self.bundle=Path(bundle); self.report=n.verify(bundle)
        self.rows=[]; self.cursor=''; self.next_cursor=None; self.filters=None
        root.title('SIRR // COMMAND CENTER'); root.geometry('1200x760'); root.minsize(850,560)
        root.configure(bg='#101923'); style=ttk.Style(root); style.theme_use('clam')
        style.configure('.',background='#101923',foreground='#e2e8f0',fieldbackground='#182632',font=('TkDefaultFont',10))
        style.configure('Treeview',background='#101923',fieldbackground='#101923',foreground='#e2e8f0',rowheight=27)
        style.configure('Treeview.Heading',background='#243647',foreground='#9be5ee')
        style.map('Treeview',background=[('selected','#24596c')]); style.map('TCombobox',fieldbackground=[('readonly','#182632')],foreground=[('readonly','#e2e8f0')])
        frame=ttk.Frame(root,padding=16); frame.pack(fill='both',expand=True)
        ttk.Label(frame,text='SIRR // COMMAND CENTER',font=('TkDefaultFont',22,'bold'),foreground='#8ce0ed').pack(anchor='w')
        self.summary=ttk.Label(frame,text=f"{self.report['mode'].upper()} | {self.report['origin']} | {self.report['pages']:,} URLs | {self.report['issue_rows']:,} review rows | {len(self.report['rules'])} rules")
        self.summary.pack(anchor='w',pady=(4,12))
        controls=ttk.Frame(frame); controls.pack(fill='x')
        self.rule=tk.StringVar(value='All rules'); self.prefix=tk.StringVar(); self.obs=tk.StringVar(value='all'); self.status=tk.StringVar(value='0')
        for label,var,width,values in [('Rule',self.rule,32,['All rules']+list(self.report['rules'])),('URL prefix',self.prefix,30,None),('HTML observed',self.obs,8,['all','yes','no']),('Status (0=all)',self.status,8,None)]:
            cell=ttk.Frame(controls); cell.pack(side='left',padx=(0,8)); ttk.Label(cell,text=label).pack(anchor='w')
            if values: ttk.Combobox(cell,textvariable=var,values=values,width=width,state='readonly').pack()
            else: ttk.Entry(cell,textvariable=var,width=width).pack()
        ttk.Button(controls,text='Apply',command=self.apply).pack(side='left',anchor='s')
        table=ttk.Frame(frame); table.pack(fill='both',expand=True,pady=12)
        self.tree=ttk.Treeview(table,columns=('url','status','html','hash'),show='headings',selectmode='browse')
        for k,label,width in [('url','URL',480),('status','HTTP',65),('html','HTML',65),('hash','SHA-256',300)]:
            self.tree.heading(k,text=label); self.tree.column(k,width=width,minwidth=55,stretch=k in ('url','hash'))
        scroll=ttk.Scrollbar(table,orient='vertical',command=self.tree.yview); self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); self.tree.pack(fill='both',expand=True); self.tree.bind('<Double-1>',lambda _:self.inspect())
        tools=ttk.Frame(frame); tools.pack(fill='x')
        ttk.Button(tools,text='First page',command=self.apply).pack(side='left')
        ttk.Button(tools,text='Next page',command=self.advance).pack(side='left',padx=4)
        ttk.Button(tools,text='Inspect evidence',command=self.inspect).pack(side='left',padx=4)
        ttk.Button(tools,text='Export page',command=self.export).pack(side='left',padx=4)
        ttk.Button(tools,text='Compare baseline',command=self.compare).pack(side='left',padx=4)
        self.message=tk.StringVar(); ttk.Label(frame,textvariable=self.message,foreground='#8ce0ed').pack(anchor='w',pady=8)
        ttk.Label(frame,text='Offline evidence only • Review observations, not confirmed defects • Unsigned integrity hashes • Trusted local workspace').pack(anchor='w')
        self.apply()

    def guard(self, action):
        from tkinter import messagebox
        try: return action()
        except (OSError,ValueError,TypeError,KeyError,sqlite3.Error) as exc:
            self.message.set('Operation rejected'); messagebox.showerror('SIRR',str(exc),parent=self.root)

    def apply(self):
        def action():
            filters=dict(rule='' if self.rule.get()=='All rules' else self.rule.get(),prefix=self.prefix.get(),observed=self.obs.get(),status=int(self.status.get()))
            self.load(filters,'')
        return self.guard(action)

    def load(self,filters,cursor):
        result=search(self.bundle,after=cursor,**filters)
        self.filters=filters; self.cursor=cursor; self.next_cursor=result['next_after']; self.rows=result['rows']
        self.tree.delete(*self.tree.get_children())
        for i,row in enumerate(self.rows): self.tree.insert('', 'end',iid=str(i),values=(row['url'],row['status'],'yes' if row['observed'] else 'no',row['body_sha256'] or 'unknown'))
        self.message.set(f"{len(self.rows)} rows | {'More results available' if self.next_cursor else 'End of results'} | Filters apply to supplied scope")

    def advance(self):
        if self.next_cursor: self.guard(lambda:self.load(self.filters,self.next_cursor))

    def show_text(self,title,value):
        import tkinter as tk
        win=tk.Toplevel(self.root); win.title(title); win.geometry('900x600')
        text=tk.Text(win,wrap='word',bg='#101923',fg='#e2e8f0'); text.pack(fill='both',expand=True)
        text.insert('1.0',json.dumps(value,indent=2,ensure_ascii=True)); text.configure(state='disabled')

    def inspect(self):
        selection=self.tree.selection()
        if selection: self.guard(lambda:self.show_text('Retained evidence (plain text)',detail(self.bundle,self.rows[int(selection[0])]['url'])))

    def export(self):
        from tkinter import filedialog
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension='.csv',filetypes=[('CSV','*.csv'),('JSON','*.json')])
        if path: self.guard(lambda:export_page(path,self.rows,Path(path).suffix.lower()[1:]))

    def compare(self):
        from tkinter import filedialog
        path=filedialog.askdirectory(parent=self.root,title='Select baseline NEXUS bundle')
        if path: self.guard(lambda:self.show_text('Historical comparison',n.compare(self.bundle,path)))


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('bundle',type=Path); args=p.parse_args()
    import tkinter as tk
    root=tk.Tk(); Center(root,args.bundle); root.mainloop()


if __name__=='__main__': main()
