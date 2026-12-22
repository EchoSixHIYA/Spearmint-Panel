import json
import unittest
from unittest.mock import patch

from spearmint import systemd_compose as compose
from spearmint.drivers import Capture, HostError, LogSnapshot, SystemUnitDriver


UNIT = dict(Id='meet.service', Type='oneshot', RemainAfterExit='yes', Transient='no',
            LoadState='loaded', ActiveState='active', SubState='exited', Result='success',
            MainPID='0', InvocationID='abc', ExecStart='{ path=/usr/bin/docker ; argv[]=/usr/bin/docker compose '
            '--project-directory . -p meet --env-file etc/meet.env -f base.yml -f lan.yml up --detach ; ignore_errors=no }')


def output(text):
    return Capture(0, text.encode(), b'', False)


class ComposeTest(unittest.TestCase):
    def test_discovery_checks_retained_units_in_batch(self):
        units = [UNIT, dict(UNIT, Id='job.service', Transient='yes'), dict(UNIT, Id='bad.service', Result='exit-code'),
                 dict(UNIT, Id='done.service', RemainAfterExit='no')]
        listing = 'normal.service loaded active running app\n' + ''.join(
            u['Id'] + ' loaded active exited description\n' for u in units)
        details = '\n\n'.join('\n'.join(f'{k}={v}' for k, v in u.items()) for u in units)
        with patch('spearmint.drivers.capture', side_effect=[output(listing), output(details)]) as call:
            self.assertEqual(SystemUnitDriver.running_units(), {'normal.service', 'meet.service'})
            self.assertEqual(call.call_count, 2)
        self.assertFalse(SystemUnitDriver.adoptable(dict(UNIT, ActiveState='inactive')))
        self.assertFalse(SystemUnitDriver.adoptable(dict(UNIT, Result='exit-code')))

    def test_project_only_from_direct_explicit_compose_commands(self):
        self.assertEqual(compose.project(UNIT), 'meet')
        def parse(cmd):
            return compose.project(dict(UNIT, ExecStart='argv[]=' + cmd + ' ;', WorkingDirectory='/srv/meet'))
        self.assertEqual(parse('docker-compose --project-name=room up -d'), 'room')
        for cmd in ['docker compose up -d', 'docker compose -p room down', 'sh -c docker compose -p room up -d',
                    'docker compose -p $NAME up -d', 'docker compose -p other up', 'docker compose -p meet up -d ; argv[]=foo']:
            self.assertIsNone(parse(cmd), cmd)

    def setUp(self):
        self.driver = SystemUnitDriver('/run/docker.sock')
        self.rows = [['a' * 64, 'meet-web', 'running', 'Up (healthy)', 'meet', 'False'],
                     ['b' * 64, 'meet-xmpp', 'running', 'Up (healthy)', 'meet', 'False'],
                     ['c' * 64, 'meet-job', 'exited', 'Exited (0)', 'meet', 'True']]
        for mock in (patch.object(self.driver, 'unit', return_value=UNIT),
                     patch.object(compose, 'docker_command', return_value=(['docker'], {})),
                     patch.object(compose, 'capture', side_effect=self.capture)):
            mock.start()
            self.addCleanup(mock.stop)

    def capture(self, args, **kwargs):
        if 'ls' in args:
            self.assertIn('label=com.docker.compose.project=meet', args)
            return output('\n'.join(map(json.dumps, self.rows)))
        self.assertIn(args[-1], ['a' * 64, 'b' * 64])
        self.assertIn('--timestamps', args)
        return output('2026-01-01T10:00:0' + ('1' if args[-1][0] == 'a' else '3') + 'Z hello\n')

    def test_container_health_does_not_change_systemd_control_target(self):
        obs = self.driver.inspect(None)
        self.assertEqual((obs.status, obs.health, obs.pid, obs.instance), ('running', 'healthy', 0, 'abc'))
        self.assertIn('2/2', obs.message)
        self.rows[0][2] = 'exited'
        obs = self.driver.inspect(None)
        self.assertEqual((obs.status, obs.health), ('running', 'unhealthy'))
        self.assertIn('1/2', obs.message)
        self.rows[1][4] = 'another-project'
        self.assertIsNone(self.driver.inspect(None).health)

    def test_tail_is_global_and_sources_can_fail_independently(self):
        journal = LogSnapshot('2026-01-01T10:00:02+0000 journal\n', False)
        with patch.object(self.driver, 'journal', return_value=journal):
            snapshot = self.driver.logs(None, 2)
            self.assertTrue(snapshot.truncated)
            self.assertEqual([x.split()[0] for x in snapshot.text.splitlines()], ['[systemd]', '[meet-xmpp]'])
            with patch.object(compose, 'docker_command', side_effect=HostError('denied')):
                self.assertEqual(self.driver.logs(None, 2), journal)
        with patch.object(self.driver, 'journal', side_effect=HostError('denied')):
            self.assertIn('[meet-web]', self.driver.logs(None, 2).text)
            self.rows.clear()
            with self.assertRaises(HostError):
                self.driver.logs(None, 2)
