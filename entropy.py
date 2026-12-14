
import math
from collections import Counter


def calculate_entropy(file_data):

    if not file_data:
        return 0.0

    length = len(file_data)
    frequency = Counter(file_data)

    entropy = 0.0

    for count in frequency.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def analyze_entropy(file_data):

    entropy = calculate_entropy(file_data)

    if len(file_data) < 1024:
        status = "Insufficient data"
    elif entropy >= 7.2:
        status = "High entropy"
    elif entropy >= 6.0:
        status = "Moderate entropy"
    else:
        status = "Low entropy"

    return {
        "entropy": entropy,
        "status": status
    }
