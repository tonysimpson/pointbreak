import sys
import pointbreak


def test_master_timeout():
    db = pointbreak.create_debugger(sys.executable + ' -c "import time; time.sleep(0.5)"', timeout=.25)
    try:
        db.continue_to_last_event()
    except pointbreak.Timeout:
        return
    assert False, "should have raised pointbreak.Timeout"

