def answer():
    return 42


class Greeting:
    def __init__(self, name):
        self.name = name

    def render(self):
        return f"Hello, {self.name}!"
