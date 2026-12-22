"""Grouped-session comparison of four classifiers on the controlled 3,500-event lab set."""
import csv, json, random
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, balanced_accuracy_score, classification_report,
                             confusion_matrix, f1_score, precision_score, recall_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from sklearn.utils.class_weight import compute_sample_weight

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'authshield_login_4000'
OUT=Path(__file__).resolve().parent
FEATURES=[f'ip_{w}_{m}' for w in (30,300) for m in ('failed_login_count','success_count','failure_ratio','attempts_per_minute','unique_username_count','unique_ip_count')]+[f'user_{w}_{m}' for w in (30,300) for m in ('failed_login_count','success_count','failure_ratio','attempts_per_minute','unique_username_count','unique_ip_count')]
MAP={'normal_user':'normal','brute_force_single_source':'brute_force','password_spraying':'password_spraying'}
SEED=4102026

def read(name):
    with (SOURCE/name).open(newline='',encoding='utf-8-sig') as f: return list(csv.DictReader(f))
def svg_matrix(matrix, labels, path):
    cell=100; margin=150; colors=['#0b2239','#075985','#0891b2','#22c55e']
    vmax=max(1,int(matrix.max())); out=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{margin+cell*len(labels)}" height="{margin+cell*len(labels)}"><rect width="100%" height="100%" fill="#071426"/>']
    for i,l in enumerate(labels): out.append(f'<text x="{margin+i*cell+50}" y="35" fill="white" text-anchor="middle">{l}</text><text x="{margin-8}" y="{margin+i*cell+55}" fill="white" text-anchor="end">{l}</text>')
    for i in range(len(labels)):
      for j in range(len(labels)):
        v=int(matrix[i,j]); color=colors[min(3,int(v/vmax*3))]
        out.append(f'<rect x="{margin+j*cell}" y="{margin+i*cell}" width="98" height="98" fill="{color}"/><text x="{margin+j*cell+49}" y="{margin+i*cell+56}" fill="white" text-anchor="middle">{v}</text>')
    out.append('</svg>');path.write_text(''.join(out),encoding='utf8')

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    raw, feats, ledger=read('raw_login_events.csv'),read('model_features.csv'),read('experiment_ledger.csv')
    def index(rows):
        ids=[r['event_id'] for r in rows]
        if len(ids)!=len(set(ids)): raise ValueError('duplicate event_id')
        return {r['event_id']:r for r in rows}
    ri,fi,li=map(index,(raw,feats,ledger))
    if set(ri)!=set(fi) or set(ri)!=set(li): raise ValueError('event_id sets differ')
    sessions=defaultdict(list); Xmap={}
    for eid,r in ri.items():
        label=MAP.get(li[eid]['scenario_type'])
        if not label or label != MAP.get(fi[eid]['scenario_type']): raise ValueError('unknown/inconsistent scenario label')
        row=[]
        for col in FEATURES:
            v=float(fi[eid][col]);
            if not np.isfinite(v): raise ValueError(f'non-finite feature {col}')
            row.append(v)
        Xmap[eid]=(row,label,r['experiment_session_id'])
        sessions[r['experiment_session_id']].append((eid,label))
    grouplabel={g:Counter(y for _,y in rows).most_common(1)[0][0] for g,rows in sessions.items()}
    if any(len({y for _,y in rows})!=1 for rows in sessions.values()): raise ValueError('mixed-class session needs protocol review')
    buckets=defaultdict(list)
    for g,y in grouplabel.items(): buckets[y].append(g)
    rng=random.Random(SEED); split_groups={'train':set(),'validation':set(),'test':set()}
    for y,groups in sorted(buckets.items()):
        rng.shuffle(groups); n=len(groups); a=round(n*.6); b=round(n*.2)
        split_groups['train'].update(groups[:a]); split_groups['validation'].update(groups[a:a+b]); split_groups['test'].update(groups[a+b:])
    def collect(split):
        rows=[Xmap[e] for g in split_groups[split] for e,_ in sessions[g]]
        return np.array([r[0] for r in rows]),np.array([r[1] for r in rows])
    xtr,ytr=collect('train'); xv,yv=collect('validation'); xt,yt=collect('test')
    labels=['normal','brute_force','password_spraying']
    models={
      'Logistic Regression':Pipeline([('scale',StandardScaler()),('model',LogisticRegression(max_iter=2000,class_weight='balanced',random_state=SEED))]),
      'Decision Tree':Pipeline([('model',DecisionTreeClassifier(class_weight='balanced',random_state=SEED,min_samples_leaf=3))]),
      'Random Forest':Pipeline([('model',RandomForestClassifier(n_estimators=300,class_weight='balanced_subsample',min_samples_leaf=2,n_jobs=-1,random_state=SEED))]),
      'Gradient Boosting':Pipeline([('model',GradientBoostingClassifier(random_state=SEED,n_estimators=120))]),
    }
    results=[]; reports={}; validation_scores={}; fitted={}
    for name,model in models.items():
        if name=='Gradient Boosting': model.fit(xtr,ytr,model__sample_weight=compute_sample_weight('balanced',ytr))
        else: model.fit(xtr,ytr)
        fitted[name]=model
        val_pred=model.predict(xv)
        validation_scores[name]={'macro_f1':f1_score(yv,val_pred,average='macro',zero_division=0),'balanced_accuracy':balanced_accuracy_score(yv,val_pred)}
        pred=model.predict(xt); cm=confusion_matrix(yt,pred,labels=labels)
        row={'algorithm':name,'accuracy':accuracy_score(yt,pred),'precision':precision_score(yt,pred,average='weighted',zero_division=0),'recall':recall_score(yt,pred,average='weighted',zero_division=0),'f1':f1_score(yt,pred,average='weighted',zero_division=0),'macro_f1':f1_score(yt,pred,average='macro',zero_division=0),'balanced_accuracy':balanced_accuracy_score(yt,pred)}
        results.append(row); reports[name]=classification_report(yt,pred,labels=labels,output_dict=True,zero_division=0)
        slug=name.lower().replace(' ','_'); svg_matrix(cm,labels,OUT/f'confusion_{slug}.svg')
    best=max(validation_scores,key=lambda n:(validation_scores[n]['macro_f1'],validation_scores[n]['balanced_accuracy']))
    results.sort(key=lambda x:x['algorithm'])
    (OUT/'metrics.json').write_text(json.dumps({'seed':SEED,'train':dict(Counter(ytr)),'validation':dict(Counter(yv)),'test':dict(Counter(yt)),'validation_scores':validation_scores,'test_metrics':results,'class_reports':reports,'selected_by_validation':best,'selection_rule':'validation macro F1, then balanced accuracy; test set used only for final reporting'},indent=2),encoding='utf8')
    with (OUT/'comparison.csv').open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=results[0]);w.writeheader();w.writerows(results)
    winner=clone(models[best])
    if best=='Gradient Boosting': winner.fit(xtr,ytr,model__sample_weight=compute_sample_weight('balanced',ytr))
    else: winner.fit(xtr,ytr)
    import joblib
    joblib.dump({'model':winner,'features':FEATURES,'classes':labels,'random_seed':SEED},OUT/'best_model.joblib')
    (OUT/'inspection.json').write_text(json.dumps({'raw_rows':len(raw),'feature_rows':len(feats),'ledger_rows':len(ledger),'event_id_duplicates':0,'unmatched_ids':0,'feature_count':len(FEATURES),'session_count':len(sessions),'scenario_counts':dict(Counter(MAP[li[e]['scenario_type']] for e in ri)),'raw_label_counts':dict(Counter(r['label'] for r in raw)),'split_session_counts':{k:len(v) for k,v in split_groups.items()}},indent=2),encoding='utf8')

if __name__=='__main__': main()
