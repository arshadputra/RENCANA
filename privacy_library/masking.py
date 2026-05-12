def mask_data(text):

    text = str(text)

    if len(text) <= 2:
        return "*" * len(text)

    return text[0] + "*" * (len(text)-2) + text[-1]