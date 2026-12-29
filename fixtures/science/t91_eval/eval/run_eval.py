def evaluate(preds, labels):
    correct = sum(1 for p, l in zip(preds, labels) if p == l)
    return correct / len(labels) if labels else 0.0
