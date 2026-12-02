import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"agent"))
from polling import Observer

def test_new_registration_can_be_moved_before_next_poll(tmp_path):
    events=[]
    class Handler:
        def on_any_event(self,event):events.append(event)
    observer=Observer();observer.schedule(Handler(),str(tmp_path));observer.start()
    try:
        for i in range(5):
            path=tmp_path/f"new{i}.txt";path.write_text("data")
            observer.track(str(path))
            destination=path.with_suffix(".moved");path.rename(destination)
            deadline=time.monotonic()+2
            while time.monotonic()<deadline and not any(e.event_type=="moved" and e.src_path==str(path) for e in events):time.sleep(.01)
            assert any(e.event_type=="moved" and e.src_path==str(path) and e.dest_path==str(destination) for e in events)
    finally:
        observer.stop();observer.join(3)


def test_rename_across_two_snapshots_is_kept_as_move(tmp_path):
    events=[]
    class Handler:
        def on_any_event(self,event):events.append(event)
    source=str(tmp_path/"source");destination=str(tmp_path/"destination")
    identity=(1,123,7,1)
    observer=Observer();observer.schedule(Handler(),str(tmp_path));observer.state={source:identity}
    snapshots=iter([{}, {destination:identity}])
    def snapshot():
        try:return next(snapshots)
        except StopIteration:
            observer.stopped.set();return {destination:identity}
    observer.snapshot=snapshot
    observer.run()
    assert len(events)==1
    assert events[0].event_type=="moved" and events[0].src_path==source and events[0].dest_path==destination
