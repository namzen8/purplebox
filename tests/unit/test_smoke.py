import purplebox


def test_package_imports_and_has_a_version():
    assert purplebox.__version__ == "0.1.0a1"
