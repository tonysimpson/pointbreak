import sys
import pointbreak

def test_loading_dynamic_library_and_breaking_on_function():
    db = pointbreak.create_debugger(sys.executable + ' -c "import itertools"', timeout=10)
    bp = db.add_breakpoint('PyInit_itertools')
    event = db.next_event()
    db.continue_to_last_event()
    assert event.name == pointbreak.EVENT_NAME_TRAP
    assert bp in event.triggered, "break point should be triggered"


