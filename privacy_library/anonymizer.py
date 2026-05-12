def anonymize_data(text):

    return "USER_" + str(abs(hash(text)) % 10000)
