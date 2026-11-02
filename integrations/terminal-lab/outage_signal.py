"""Report confirmed reachability failure separately from repair authorization.

No SSH credentials, host inventory, or command dispatch belongs in this adapter.
The caller must retain its existing approval, identity and scope checks.
"""
def observation_signal(execution_state, reason, data, maintenance=False):
    state = {'healthy': 'passed', 'candidate': 'failed'}.get(execution_state, 'unknown')
    outage = (not maintenance and data.get('public_status') == 503 and
              data.get('probes', {}).get('proxy') == {'status': 503} and
              data.get('backend', {}).get('status') == 'DOWN')
    if outage and execution_state == 'unknown':
        return {'state': 'failed', 'detail': 'manual_intervention_required:' + reason}
    return {'state': state, 'detail': reason}
