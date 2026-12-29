import calc


def pytest_configure(config):
    config._bench = calc.add
