import unittest
import json
from pathlib import Path
from calibrate import convert

class Calibration(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path(__file__).with_name("example.json").read_text())
    def test_scale_and_translation(self):
        out = convert(self.data)
        self.assertEqual(out['rooms'][0]['outline_m'], [[0,0],[4,0],[4,3],[0,3]])
        self.assertEqual(out['rooms'][0]['anchors'][0]['xyz_m'], [2,1.5,1.1])
    def test_rotated(self):
        self.data.update(x_axis_px=[100,500], check_px=[-200,100])
        r = self.data['rooms'][0]
        r['outline_px'] = [[100,100],[100,500],[-200,500],[-200,100]]
        r['anchors'][0]['xy_px'] = [-50,300]
        self.test_scale_and_translation()
    def test_bad_reference(self):
        for part in [dict(check_px=[150,400]),dict(check_px=[100,-200]),dict(distance_m=0),dict(x_axis_px=[100,100])]:
            with self.assertRaises(ValueError):
                convert({**self.data, **part})
    def test_duplicate(self):
        self.data['rooms'] *= 2
        with self.assertRaises(ValueError):
            convert(self.data)
    def test_outside(self):
        self.data['rooms'][0]['anchors'][0]['xy_px'] = [600,300]
        with self.assertRaises(ValueError):
            convert(self.data)
    def test_crossed(self):
        self.data['rooms'][0]['outline_px'] = [[100,100],[500,400],[100,400],[500,100]]
        with self.assertRaises(ValueError):
            convert(self.data)

if __name__ == '__main__':
    unittest.main()
