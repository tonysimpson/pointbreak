import pointbreak


def test_create_debug_cat():
    db = pointbreak.create_debugger('cat /dev/null')
    event = db.next_event()
    assert event.name == pointbreak.EVENT_NAME_EXITED


def test_create_debug_no_such_file():
    try:
        pointbreak.create_debugger('zxZUl8a1pp')
    except pointbreak.ExecutableNotFound:
        return
    assert False, "should have raised pointbreak.ExecutableNotFound"


def test_create_debug_not_on_path():
    try:
        pointbreak.create_debugger('zxZUl8a1pp', environment={'PATH': '/usr/bin'})
    except pointbreak.ExecutableNotFound as error:
        assert 'Could not find' in str(error)
        return
    assert False, "should have raised pointbreak.ExecutableNotFound"
