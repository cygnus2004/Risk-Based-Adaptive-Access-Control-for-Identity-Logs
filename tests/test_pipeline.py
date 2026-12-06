from pipeline import load_split, fit, process_event

if __name__ == "__main__":
    train, test = load_split()
    system = fit(train)
    print(system)
    for e in test[:5]:
        print(process_event(e, system))