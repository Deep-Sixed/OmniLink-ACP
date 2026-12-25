"""Shared set-up for the 3a-2 tests: a registry with one upstream per synthetic adapter."""

from omnilink.core.dispatch import Dispatcher
from omnilink.core.policy import Evaluator
from omnilink.core.registry import Registry
from omnilink.core.store import Store
from omnilink.core.tasks import TaskLedger
from synthetic_adapters import StreamAdapter, TaskAdapter, UnaryAdapter


class World:
    def __init__(self, path, hooks=(), limits=None, delegations=None):
        self.store = Store(path)
        self.reg = Registry(self.store)
        self.unary, self.streaming, self.tasks_adapter = UnaryAdapter(), StreamAdapter(), TaskAdapter()
        self.adapters = {a.protocol: a for a in (self.unary, self.streaming, self.tasks_adapter)}
        self.ids = {}
        for namespace, adapter in (('uni', self.unary), ('str', self.streaming), ('job', self.tasks_adapter)):
            upstream = self.reg.register_upstream(namespace, adapter.protocol, {'url': f'https://{namespace}.example'})
            self.ids[namespace] = upstream
            self.refresh(namespace)
        for principal in ('alice', 'bob', 'carol'):
            self.reg.add_principal(principal)
        self.evaluator = Evaluator(self.reg, delegations)
        kwargs = {'hooks': hooks}
        if limits is not None:
            kwargs['limits'] = limits
        self.dispatcher = Dispatcher(self.evaluator, self.adapters, **kwargs)
        self.ledger = TaskLedger(self.dispatcher)

    def refresh(self, namespace, descriptors=None):
        upstream = self.reg.get_upstream(self.ids[namespace])
        adapter = {'uni': self.unary, 'str': self.streaming, 'job': self.tasks_adapter}[namespace]
        if descriptors is None:
            descriptors = adapter.DESCRIPTORS
        return self.reg.refresh_catalogue(upstream.id, descriptors, upstream_revision=upstream.revision)

    def allow(self, principal, capability_id, kind='principal'):
        namespace = capability_id.split(':', 1)[1].split('/', 1)[0]
        grants = []
        for target_kind, target in (('upstream', namespace), ('capability', capability_id)):
            grants.append(self.reg.grant(kind, principal, 'allow', target_kind, target,
                                         expect=self.reg.binding_for(target_kind, target)))
        return grants

    def close(self):
        self.store.close()

