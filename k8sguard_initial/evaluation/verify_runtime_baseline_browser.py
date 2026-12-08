"""Exercise the local dashboard with Firefox and a running geckodriver."""
import argparse
import json
import time
from pathlib import Path

import requests

APP = Path(__file__).resolve().parents[1]


def wait_for(check, description):
    for _ in range(100):
        if value := check():
            return value
        time.sleep(0.2)
    raise AssertionError(f'Timed out waiting for {description}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--webdriver', default='http://127.0.0.1:4445')
    parser.add_argument('--frontend', default='http://127.0.0.1:5173/')
    parser.add_argument('--live-report', type=Path)
    args = parser.parse_args()

    def command(method, path, body=None):
        response = requests.request(method, args.webdriver + path, json=body, timeout=35)
        value = response.json()['value']
        if not response.ok:
            raise RuntimeError(value['message'])
        return value

    capabilities = {'browserName': 'firefox', 'moz:firefoxOptions': {'args': ['-headless']}}
    session = '/session/' + command('POST', '/session', {'capabilities': {'alwaysMatch': capabilities}})['sessionId']

    def post(path, body):
        return command('POST', session + path, body)

    def js(script, *values):
        return post('/execute/sync', {'script': script, 'args': values})

    def upload(path):
        control = post('/element', {'using': 'css selector', 'value': '.runtime-baseline input[name=replay]'})
        post('/element/' + next(iter(control.values())) + '/value', {'text': str(path.resolve())})

    def assert_counts(expected):
        fields = ('audit', 'opportunities', 'runs', 'process', 'tcp')
        actual = js("return Object.fromEntries([...document.querySelectorAll('[data-count]')].map(e => [e.dataset.count, Number(e.textContent)]))")
        assert actual == dict(zip(fields, expected)), actual

    try:
        post('/window/rect', {'width': 1440, 'height': 1080})
        post('/url', {'url': args.frontend})
        wait_for(lambda: js("return !document.querySelector('.launch') && !!document.querySelector('.rail-item')"), 'navigation')
        js("const item = [...document.querySelectorAll('.rail-item')].find(e => e.textContent.includes('Runtime Baseline')); item.click();")
        wait_for(lambda: js("return document.querySelector('.runtime-baseline')?.textContent.includes('No baseline loaded')"), 'empty baseline')
        upload(APP / 'frontend' / 'package.json')
        wait_for(lambda: js("return document.querySelector('.runtime-baseline [role=alert]')?.textContent.includes('Expected a normalized')"), 'invalid import message')
        upload(APP / 'fixtures' / 'runtime_baseline_synthetic.json')
        wait_for(lambda: js("return document.querySelector('.baseline-workload h2')?.textContent === 'nightly'"), 'synthetic workload')
        assert_counts((1, 2, 1, 1, 1))
        assert js("return document.querySelector('.runtime-baseline').textContent.includes('insufficient identity metadata')")
        assert js("return document.querySelector('.runtime-baseline').textContent.includes('pod uid unavailable')")
        assert not js("return !!document.querySelector('.runtime-baseline [role=alert]')")
        print('PASS Firefox empty state, invalid import recovery, synthetic baseline and unattributed evidence')
        if args.live_report:
            original = json.loads(args.live_report.read_text())
            expected = next(row for row in original['workloads'] if row['process_observations'] and row['tcp_connect_observations'])
            identity = expected['workload']
            upload(args.live_report)
            wait_for(lambda: js("return document.querySelector('.runtime-baseline select[name=workload]') && [...document.querySelector('.runtime-baseline select[name=workload]').options].some(o => o.value === arguments[0])", identity['uid']), 'live workload selector')
            js("const select = document.querySelector('.runtime-baseline select[name=workload]'); select.value=arguments[0]; select.dispatchEvent(new Event('change',{bubbles:true}));", identity['uid'])
            wait_for(lambda: js("return document.querySelector('.baseline-workload h2')?.textContent === arguments[0]", identity['name']), 'selected live workload')
            schedule = expected['scheduling']
            assert_counts((expected['api_permission_uses'], len(schedule['configuration']['scheduled_opportunities']),
                           len(schedule['observed_runs']), expected['process_observations'], expected['tcp_connect_observations']))
            for event in original['falco']['events']:
                evidence = event['process_name'] if event['type'] == 'process_exec' else f"{event['destination_ip']}:{event['destination_port']}"
                assert js("return document.querySelector('.baseline-workload').textContent.includes(arguments[0])", evidence)
            assert js("return document.querySelector('.baseline-workload').textContent.includes(arguments[0])", schedule['observed_runs'][0]['job']['name'])
            print(f"PASS Firefox {identity['name']} shows the live audit count, schedule, process and TCP evidence")
    finally:
        command('DELETE', session)


if __name__ == '__main__':
    main()
