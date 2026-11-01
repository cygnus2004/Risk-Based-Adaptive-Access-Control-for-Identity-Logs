import numpy as np
from pipeline import load_split
from features import build_baseline, build_feature_table

train, test = load_split()
base = build_baseline(train)
Xtr = np.array(build_feature_table(train, base))
Xte = np.array(build_feature_table(test, base))

names = ["hour_sin", "hour_cos", "actor_freq", "name_freq", "is_error", "user_type_code"]
for i, n in enumerate(names):
    print(f"{n:15} train {Xtr[:, i].mean():.5f}   test {Xte[:, i].mean():.5f}")

unseen_name = sum(1 for e in test if base["event_name"].get(e["event_name"], 0) == 0)
print("test events with unseen event_name:", unseen_name)