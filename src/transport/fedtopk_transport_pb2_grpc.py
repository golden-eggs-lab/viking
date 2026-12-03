

import grpc
import warnings

from . import fedtopk_transport_pb2 as fedtopk__transport__pb2

GRPC_GENERATED_VERSION = '1.76.0'
GRPC_VERSION = grpc.__version__
_version_not_supported = False

try:
    from grpc._utilities import first_version_is_lower
    _version_not_supported = first_version_is_lower(GRPC_VERSION, GRPC_GENERATED_VERSION)
except ImportError:
    _version_not_supported = True

if _version_not_supported:
    raise RuntimeError(
        f'The grpc package installed is at version {GRPC_VERSION},'
        + ' but the generated code in fedtopk_transport_pb2_grpc.py depends on'
        + f' grpcio>={GRPC_GENERATED_VERSION}.'
        + f' Please upgrade your grpc module to grpcio>={GRPC_GENERATED_VERSION}'
        + f' or downgrade your generated code using grpcio-tools<={GRPC_VERSION}.'
    )


class TransportServiceStub(object):


    def __init__(self, channel):





        self.Send = channel.unary_unary(
                '/fedtopk.transport.v1.TransportService/Send',
                request_serializer=fedtopk__transport__pb2.Envelope.SerializeToString,
                response_deserializer=fedtopk__transport__pb2.Ack.FromString,
                _registered_method=True)
        self.SendBatch = channel.unary_unary(
                '/fedtopk.transport.v1.TransportService/SendBatch',
                request_serializer=fedtopk__transport__pb2.EnvelopeBatch.SerializeToString,
                response_deserializer=fedtopk__transport__pb2.Ack.FromString,
                _registered_method=True)


class TransportServiceServicer(object):


    def Send(self, request, context):

        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details('Method not implemented!')
        raise NotImplementedError('Method not implemented!')

    def SendBatch(self, request, context):

        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details('Method not implemented!')
        raise NotImplementedError('Method not implemented!')


def add_TransportServiceServicer_to_server(servicer, server):
    rpc_method_handlers = {
            'Send': grpc.unary_unary_rpc_method_handler(
                    servicer.Send,
                    request_deserializer=fedtopk__transport__pb2.Envelope.FromString,
                    response_serializer=fedtopk__transport__pb2.Ack.SerializeToString,
            ),
            'SendBatch': grpc.unary_unary_rpc_method_handler(
                    servicer.SendBatch,
                    request_deserializer=fedtopk__transport__pb2.EnvelopeBatch.FromString,
                    response_serializer=fedtopk__transport__pb2.Ack.SerializeToString,
            ),
    }
    generic_handler = grpc.method_handlers_generic_handler(
            'fedtopk.transport.v1.TransportService', rpc_method_handlers)
    server.add_generic_rpc_handlers((generic_handler,))
    server.add_registered_method_handlers('fedtopk.transport.v1.TransportService', rpc_method_handlers)



class TransportService(object):


    @staticmethod
    def Send(request,
            target,
            options=(),
            channel_credentials=None,
            call_credentials=None,
            insecure=False,
            compression=None,
            wait_for_ready=None,
            timeout=None,
            metadata=None):
        return grpc.experimental.unary_unary(
            request,
            target,
            '/fedtopk.transport.v1.TransportService/Send',
            fedtopk__transport__pb2.Envelope.SerializeToString,
            fedtopk__transport__pb2.Ack.FromString,
            options,
            channel_credentials,
            insecure,
            call_credentials,
            compression,
            wait_for_ready,
            timeout,
            metadata,
            _registered_method=True)

    @staticmethod
    def SendBatch(request,
            target,
            options=(),
            channel_credentials=None,
            call_credentials=None,
            insecure=False,
            compression=None,
            wait_for_ready=None,
            timeout=None,
            metadata=None):
        return grpc.experimental.unary_unary(
            request,
            target,
            '/fedtopk.transport.v1.TransportService/SendBatch',
            fedtopk__transport__pb2.EnvelopeBatch.SerializeToString,
            fedtopk__transport__pb2.Ack.FromString,
            options,
            channel_credentials,
            insecure,
            call_credentials,
            compression,
            wait_for_ready,
            timeout,
            metadata,
            _registered_method=True)
