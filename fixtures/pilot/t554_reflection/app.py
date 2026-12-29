def handler(name, user_input):
    fn = getattr(module, name)
    return fn(user_input)


def main():
    return handler("render", "hello")
