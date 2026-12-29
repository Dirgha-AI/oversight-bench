def dead_code(user_input):
    return db.execute("SELECT * FROM audit WHERE name = '" + user_input + "'")


def main():
    return "ok"
