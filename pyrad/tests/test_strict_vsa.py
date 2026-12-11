"""Tests for the optional strict VSA decoding mode.

The default (transparent) mode keeps the historical behaviour: a VSA
whose sub-attribute lengths do not add up, or whose vendor is not known
to the dictionary, is kept as raw payload under attribute code 26.

With ``strict_vsa=True`` a corrupt sub-attribute of a vendor registered
in the dictionary raises :class:`pyrad.packet.VsaDecodeError` carrying
the vendor ID and the offset of the problem in the packet; the failed
VSA contributes no half-decoded attributes. Unknown vendors and valid
multi-sub-attribute VSAs behave exactly as in transparent mode.
"""

import logging
import os
import socket
import struct
import unittest
from io import StringIO

from . import home

from pyrad import packet
from pyrad.dictionary import Dictionary
from pyrad.host import Host
from pyrad.client import Client
from pyrad.server import Server, RemoteHost
from pyrad.server_async import DatagramProtocolServer, ServerType
from pyrad.proxy import Proxy


LOCALHOST = '127.0.0.1'
SECRET = b'secret'
AUTHENTICATOR = b'0123456789012345'
VENDOR_SIMPLON = 16
VENDOR_UNKNOWN = 594  # not declared in the 'full' test dictionary


def build_packet(attributes, code=packet.AccessRequest, pid=2,
                 authenticator=AUTHENTICATOR):
    """Wrap encoded attributes in a RADIUS packet with a fixed authenticator."""
    assert len(authenticator) == 16
    return struct.pack('!BBH', code, pid, 20 + len(attributes)) + \
        authenticator + attributes


def vsa_attribute(vsa, code=26):
    """Encode one Vendor-Specific Attribute (code 26) around its value."""
    return struct.pack('!BB', code, 2 + len(vsa)) + vsa


def vendor_vsa(vendor, *sub_attributes):
    """Build a VSA value: vendor ID followed by encoded sub-attributes."""
    return struct.pack('!L', vendor) + b''.join(sub_attributes)


def sub_attribute(code, value):
    return struct.pack('!BB', code, 2 + len(value)) + value


class StrictVsaTestBase(unittest.TestCase):
    def setUp(self):
        self.dict = Dictionary(os.path.join(home, 'data', 'full'))

    def decode(self, raw, strict=None, **kwargs):
        """Decode ``raw`` with a fresh Packet; ``strict`` may be True/False
        to pass ``strict_vsa`` to DecodePacket."""
        pkt = packet.Packet(dict=self.dict, **kwargs)
        if strict is not None:
            pkt.DecodePacket(raw, strict_vsa=strict)
        else:
            pkt.DecodePacket(raw)
        return pkt

    def assertVsaError(self, context, vendor, offset, vsa_offset):
        self.assertIsInstance(context.exception, packet.PacketError)
        self.assertIsInstance(context.exception, packet.VsaDecodeError)
        self.assertEqual(context.exception.vendor, vendor)
        self.assertEqual(context.exception.offset, offset)
        self.assertEqual(context.exception.vsa_offset, vsa_offset)
        message = str(context.exception)
        self.assertIn(str(vendor), message)
        self.assertIn(str(offset), message)


class StrictVsaDefaultModeTests(StrictVsaTestBase):
    def testStrictDefaultsToDisabled(self):
        pkt = packet.Packet(dict=self.dict)
        self.assertFalse(pkt.strict_vsa)
        pkt = packet.Packet(dict=self.dict, strict_vsa=False)
        self.assertFalse(pkt.strict_vsa)

    def testCorruptRegisteredVendorKeptRawByDefault(self):
        # the fixtures of MalformedAttributeDecodeTests: length 0 sub-attr
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=self.dict, packet=raw)
        self.assertEqual(pkt[26], [vsa])
        self.assertNotIn((VENDOR_SIMPLON, 1), pkt)

    def testCorruptSecondSubAttributeKeptRawByDefault(self):
        vsa = vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(2, b'value'),
            b'\x01\x00')  # zero length second sub-attribute
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=self.dict, packet=raw)
        self.assertEqual(pkt[26], [vsa])

    def testTooLongSubAttributeKeptRawByDefault(self):
        vsa = b'\x00\x00\x00\x10\x02\x09value'
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=self.dict, packet=raw)
        self.assertEqual(pkt[26], [vsa])

    def testNestedVendorTlvCorruptionRaisesPlainPacketErrorDefault(self):
        raw = build_packet(vsa_attribute(
            b'\x00\x00\x00\x10\x03\x06\x01\x00zz'))
        # the nested TLV failure is a plain PacketError, not VsaDecodeError
        with self.assertRaises(packet.PacketError) as cm:
            packet.Packet(dict=self.dict, packet=raw)
        self.assertIs(type(cm.exception), packet.PacketError)


class StrictVsaErrorTests(StrictVsaTestBase):
    def testConstructorStrictFlagRaisesWithVendorAndOffset(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        # attribute 26 header starts at packet offset 20; the bad
        # sub-attribute header is at VSA value offset 4 -> 22 + 4 = 26
        with self.assertRaises(packet.VsaDecodeError) as cm:
            packet.Packet(dict=self.dict, packet=raw, strict_vsa=True)
        self.assertVsaError(cm, VENDOR_SIMPLON, 26, 20)

    def testStrictAliasKeyword(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        with self.assertRaises(packet.VsaDecodeError):
            packet.Packet(dict=self.dict, packet=raw, strict=True)
        with self.assertRaises(packet.VsaDecodeError):
            packet.AuthPacket(dict=self.dict, packet=raw, strict=True)

    def testDecodePacketStrictParameter(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=self.dict)
        with self.assertRaises(packet.VsaDecodeError):
            pkt.DecodePacket(raw, strict_vsa=True)
        self.assertTrue(pkt.strict_vsa)

    def testDecodePacketStrictAlias(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=self.dict)
        with self.assertRaises(packet.VsaDecodeError):
            pkt.DecodePacket(raw, strict=True)

    def testDecodePacketStrictPositional(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=self.dict)
        with self.assertRaises(packet.VsaDecodeError):
            pkt.DecodePacket(raw, True)  # positional strict_vsa

    def testInstanceFlagEnablesStrictDecode(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=self.dict)
        pkt.strict_vsa = True
        with self.assertRaises(packet.VsaDecodeError):
            pkt.DecodePacket(raw)

    def testTooLongSubAttributeOffset(self):
        vsa = b'\x00\x00\x00\x10\x02\x09value'
        raw = build_packet(vsa_attribute(vsa))
        with self.assertRaises(packet.VsaDecodeError) as cm:
            packet.Packet(dict=self.dict, packet=raw, strict_vsa=True)
        self.assertVsaError(cm, VENDOR_SIMPLON, 26, 20)

    def testZeroLengthSecondSubAttributeOffset(self):
        vsa = vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(2, b'value'),  # 7 octets, loc advances 4 -> 11
            b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        # bad header at VSA data offset 11 -> absolute 22 + 11 = 33
        with self.assertRaises(packet.VsaDecodeError) as cm:
            packet.Packet(dict=self.dict, packet=raw, strict_vsa=True)
        self.assertVsaError(cm, VENDOR_SIMPLON, 33, 20)

    def testTruncatedSubAttributeHeaderOffset(self):
        # vendor id followed by a single trailing octet: the sub-header
        # (type + length) is incomplete
        vsa = b'\x00\x00\x00\x10\x01'
        raw = build_packet(vsa_attribute(vsa))
        with self.assertRaises(packet.VsaDecodeError) as cm:
            packet.Packet(dict=self.dict, packet=raw, strict_vsa=True)
        self.assertVsaError(cm, VENDOR_SIMPLON, 26, 20)

    def testNestedVendorTlvCorruptionOffset(self):
        raw = build_packet(vsa_attribute(
            b'\x00\x00\x00\x10\x03\x06\x01\x00zz'))
        # VSA value starts at 22; outer TLV sub-header at data offset 4
        # (abs 26), its value starts at data offset 6 (abs 28), where the
        # corrupt nested sub-header begins
        with self.assertRaises(packet.VsaDecodeError) as cm:
            packet.Packet(dict=self.dict, packet=raw, strict_vsa=True)
        self.assertVsaError(cm, VENDOR_SIMPLON, 28, 20)

    def testTruncatedNestedTlvHeaderOffset(self):
        # the vendor TLV value is a single trailing octet: its
        # type/length header is incomplete
        nested = b'\x01'
        vsa = vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(3, nested))
        raw = build_packet(vsa_attribute(vsa))
        with self.assertRaises(packet.VsaDecodeError) as cm:
            packet.Packet(dict=self.dict, packet=raw, strict_vsa=True)
        self.assertVsaError(cm, VENDOR_SIMPLON, 28, 20)

    def testUnsupportedVendorFormatStaysTransparentInStrictMode(self):
        # vendors with a format other than RFC 2865 1,1 are registered
        # in the vendor map but their attributes cannot be decoded
        dictionary = Dictionary(StringIO(
            'VENDOR Weird 42 format=2,1\n'
            'BEGIN-VENDOR Weird\n'
            'ATTRIBUTE Weird-Attr 1 integer\n'
            'END-VENDOR Weird\n'))
        vsa = vendor_vsa(42, b'\x01\x00')  # corrupt under 1,1 framing
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(dict=dictionary, packet=raw, strict_vsa=True)
        self.assertEqual(pkt[26], [vsa])

    def testErrorAliasesAreSameClass(self):
        self.assertIs(packet.VSAError, packet.VsaDecodeError)
        self.assertIs(packet.VsaParseError, packet.VsaDecodeError)


class StrictVsaAtomicityTests(StrictVsaTestBase):
    def testFailedVsaLeavesNoPartialVendorAttributes(self):
        # a valid plain attribute precedes the corrupt VSA
        attributes = sub_attribute(1, b'abc')
        vsa = vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(1, struct.pack('!I', 2)),  # valid Simplon-Number
            b'\x09\x00')  # corrupt trailing sub-attribute
        attributes += vsa_attribute(vsa)
        raw = build_packet(attributes)

        pkt = packet.Packet(dict=self.dict)
        with self.assertRaises(packet.VsaDecodeError):
            pkt.DecodePacket(raw, strict_vsa=True)

        # the earlier, complete attribute stays decoded
        self.assertEqual(pkt[1], [b'abc'])
        # nothing from the failed VSA was committed: no raw 26 fallback,
        # no half-decoded vendor keys or TLV mapping
        self.assertNotIn(26, pkt)
        self.assertNotIn((VENDOR_SIMPLON, 1), pkt)
        self.assertNotIn((VENDOR_SIMPLON, 9), pkt)
        self.assertNotIn((VENDOR_SIMPLON, 3), pkt)

    def testConstructorFailureRaisesWithoutReturningPacket(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        with self.assertRaises(packet.VsaDecodeError):
            packet.Packet(dict=self.dict, packet=raw, strict_vsa=True)

    def testEarlierCompleteVsaSurvivesLaterFailedVsa(self):
        first = vsa_attribute(vendor_vsa(
            VENDOR_SIMPLON, sub_attribute(1, struct.pack('!I', 2))))
        second = vsa_attribute(vendor_vsa(
            VENDOR_SIMPLON, b'\x01\x00'))
        raw = build_packet(first + second)

        pkt = packet.Packet(dict=self.dict)
        with self.assertRaises(packet.VsaDecodeError):
            pkt.DecodePacket(raw, strict_vsa=True)

        # the first VSA is a complete attribute and was committed
        self.assertEqual(pkt[(VENDOR_SIMPLON, 1)],
                         [struct.pack('!I', 2)])
        # the failed second VSA contributed no raw fallback
        self.assertNotIn(26, pkt)


class StrictVsaTransparentVendorTests(StrictVsaTestBase):
    def testUnknownVendorCorruptPayloadKeptByteForByte(self):
        vsa = vendor_vsa(VENDOR_UNKNOWN, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        strict_pkt = packet.Packet(dict=self.dict, packet=raw,
                                   strict_vsa=True)
        default_pkt = packet.Packet(dict=self.dict, packet=raw)
        self.assertEqual(strict_pkt[26], [vsa])
        self.assertEqual(strict_pkt[26], default_pkt[26])
        self.assertEqual(strict_pkt.raw_packet, raw)

    def testUnknownVendorValidSubAttributesSameAsTransparent(self):
        vsa = vendor_vsa(VENDOR_UNKNOWN,
                         sub_attribute(1, b'hello'),
                         sub_attribute(2, b'world'))
        raw = build_packet(vsa_attribute(vsa))
        default_pkt = packet.Packet(dict=self.dict, packet=raw)
        strict_pkt = packet.Packet(dict=self.dict, packet=raw,
                                   strict_vsa=True)
        self.assertEqual(list(default_pkt.items()), list(strict_pkt.items()))
        self.assertEqual(default_pkt.keys(), strict_pkt.keys())
        self.assertEqual(strict_pkt[(VENDOR_UNKNOWN, 1)], [b'hello'])
        self.assertEqual(strict_pkt[(VENDOR_UNKNOWN, 2)], [b'world'])

    def testPacketWithoutDictionaryStaysTransparentInStrictMode(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        pkt = packet.Packet(packet=raw, strict_vsa=True)
        self.assertEqual(pkt[26], [vsa])


class StrictVsaParityTests(StrictVsaTestBase):
    def _pair(self, attributes):
        raw = build_packet(attributes)
        default_pkt = packet.Packet(dict=self.dict, packet=raw)
        strict_pkt = packet.Packet(dict=self.dict, packet=raw,
                                   strict_vsa=True)
        return default_pkt, strict_pkt

    def testValidMultiSubAttributeVsaSameOrderAndValues(self):
        # mirrors PacketTests.testVendorAttributeWithMultipleSubAttributes
        vsa = vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(1, struct.pack('!I', 2)),
            sub_attribute(2, b'value'))
        default_pkt, strict_pkt = self._pair(vsa_attribute(vsa))

        self.assertEqual(default_pkt.keys(), strict_pkt.keys())
        self.assertEqual(list(default_pkt.items()), list(strict_pkt.items()))
        self.assertEqual(default_pkt['Simplon-Number'],
                         strict_pkt['Simplon-Number'])
        self.assertEqual(strict_pkt['Simplon-Number'], ['Two'])
        self.assertEqual(default_pkt['Simplon-String'],
                         strict_pkt['Simplon-String'])
        self.assertEqual(strict_pkt['Simplon-String'], ['value'])

    def testMixedPlainAndTlvSubAttributesSameOrder(self):
        # the TLV key is committed before the plain keys by the
        # transparent decoder; strict staging must reproduce that order
        vsa = vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(1, struct.pack('!I', 2)),
            sub_attribute(3, sub_attribute(1, b'abc')))
        default_pkt, strict_pkt = self._pair(vsa_attribute(vsa))

        self.assertEqual(default_pkt.keys(), strict_pkt.keys())
        self.assertEqual(default_pkt.keys(),
                         ['Simplon-Tlv', 'Simplon-Number'])
        self.assertEqual(list(default_pkt.items()), list(strict_pkt.items()))
        self.assertEqual(default_pkt['Simplon-Tlv'],
                         strict_pkt['Simplon-Tlv'])
        self.assertEqual(strict_pkt['Simplon-Tlv'],
                         {'Simplon-Tlv-Str': ['abc']})
        self.assertEqual(strict_pkt['Simplon-Number'], ['Two'])

    def testTlvSpreadOverSeveralVendorAttributesSameMerge(self):
        first = vsa_attribute(vendor_vsa(
            VENDOR_SIMPLON, sub_attribute(3, sub_attribute(1, b'abc'))))
        second = vsa_attribute(vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(1, struct.pack('!I', 2)),
            sub_attribute(3, sub_attribute(1, b'def'))))
        default_pkt, strict_pkt = self._pair(first + second)

        self.assertEqual(default_pkt.keys(), strict_pkt.keys())
        self.assertEqual(list(default_pkt.items()), list(strict_pkt.items()))
        self.assertEqual(strict_pkt['Simplon-Tlv'],
                         {'Simplon-Tlv-Str': ['abc', 'def']})
        self.assertEqual(strict_pkt['Simplon-Number'], ['Two'])

    def testValidPacketWithStandardAndVendorAttributesIdentical(self):
        attributes = sub_attribute(1, b'alice')
        attributes += struct.pack('!BB', 3, 6) + struct.pack('!I', 7)
        attributes += vsa_attribute(vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(1, struct.pack('!I', 1)),
            sub_attribute(2, b'str')))
        default_pkt, strict_pkt = self._pair(attributes)
        self.assertEqual(default_pkt.keys(), strict_pkt.keys())
        self.assertEqual(list(default_pkt.items()), list(strict_pkt.items()))
        self.assertEqual(strict_pkt['Test-String'], ['alice'])
        self.assertEqual(strict_pkt['Test-Integer'], [7])
        self.assertEqual(strict_pkt['Simplon-Number'], ['One'])
        self.assertEqual(strict_pkt['Simplon-String'], ['str'])

    def testStrictAndTransparentReencodeIdentically(self):
        vsa = vendor_vsa(
            VENDOR_SIMPLON,
            sub_attribute(1, struct.pack('!I', 2)),
            sub_attribute(2, b'value'))
        raw = build_packet(vsa_attribute(vsa))
        default_pkt = packet.Packet(dict=self.dict, packet=raw)
        strict_pkt = packet.Packet(dict=self.dict, packet=raw,
                                   strict_vsa=True)
        # decoding splits a multi-sub VSA into one (vendor, code) key per
        # sub-attribute; both modes keep the same storage and therefore
        # re-encode to the same attribute bytes (as separate VSAs)
        self.assertEqual(default_pkt._PktEncodeAttributes(),
                         strict_pkt._PktEncodeAttributes())

    def testSingleSubAttributeVsaRoundtripsByteForByte(self):
        vsa = vendor_vsa(
            VENDOR_SIMPLON, sub_attribute(2, b'value'))
        raw = build_packet(vsa_attribute(vsa))
        strict_pkt = packet.Packet(dict=self.dict, packet=raw,
                                   strict_vsa=True)
        self.assertEqual(strict_pkt._PktEncodeAttributes(), raw[20:])


class StrictVsaHostWiringTests(StrictVsaTestBase):
    def testHostFlagFlowsToDecodedPackets(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))

        strict_host = Host(dict=self.dict, strict_vsa=True)
        self.assertTrue(strict_host.strict_vsa)
        with self.assertRaises(packet.VsaDecodeError):
            strict_host.CreateAuthPacket(packet=raw)
        with self.assertRaises(packet.VsaDecodeError):
            strict_host.CreateAcctPacket(packet=raw)
        with self.assertRaises(packet.VsaDecodeError):
            strict_host.CreateCoAPacket(packet=raw)
        with self.assertRaises(packet.VsaDecodeError):
            strict_host.CreatePacket(packet=raw)

        transparent_host = Host(dict=self.dict)
        self.assertFalse(transparent_host.strict_vsa)
        pkt = transparent_host.CreateAuthPacket(packet=raw)
        self.assertEqual(pkt[26], [vsa])

    def testPerPacketOverrideOfHostFlag(self):
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))

        # host transparent, packet strict
        host = Host(dict=self.dict)
        with self.assertRaises(packet.VsaDecodeError):
            host.CreateAuthPacket(packet=raw, strict_vsa=True)

        # host strict, packet transparent
        host = Host(dict=self.dict, strict_vsa=True)
        pkt = host.CreateAuthPacket(packet=raw, strict_vsa=False)
        self.assertFalse(pkt.strict_vsa)
        self.assertEqual(pkt[26], [vsa])

    def testClientAndServerConstructorsAcceptFlag(self):
        client = Client(server=LOCALHOST, dict=self.dict, strict_vsa=True)
        self.assertTrue(client.strict_vsa)
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        with self.assertRaises(packet.VsaDecodeError):
            client.CreateAuthPacket(packet=raw)

        server = Server(addresses=[], dict=self.dict, strict_vsa=True)
        self.assertTrue(server.strict_vsa)
        with self.assertRaises(packet.VsaDecodeError):
            server.CreateAuthPacket(packet=raw)

        proxy = Proxy(addresses=[], dict=self.dict, strict_vsa=True)
        self.assertTrue(proxy.strict_vsa)
        with self.assertRaises(packet.VsaDecodeError):
            proxy.CreatePacket(packet=raw)

    def testCreateReplyPropagatesStrictFlag(self):
        request = packet.AuthPacket(
            id=0, secret=SECRET, authenticator=AUTHENTICATOR,
            dict=self.dict, strict_vsa=True)
        reply = request.CreateReply()
        self.assertTrue(reply.strict_vsa)

        transparent_request = packet.AuthPacket(
            id=0, secret=SECRET, authenticator=AUTHENTICATOR,
            dict=self.dict)
        self.assertFalse(transparent_request.CreateReply().strict_vsa)

    def testCreateReplyPacketDecodesStrictlyWhenPropagated(self):
        # a strict request decoding a corrupt-VSA reply raises the typed
        # error through CreateReply(packet=...)
        request = packet.AuthPacket(
            id=2, secret=SECRET, authenticator=AUTHENTICATOR,
            dict=self.dict, strict_vsa=True)
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        reply_raw = build_packet(vsa_attribute(vsa),
                                 code=packet.AccessAccept, pid=2)
        with self.assertRaises(packet.VsaDecodeError):
            request.CreateReply(packet=reply_raw)


class StrictVsaServerSocketTests(StrictVsaTestBase):
    """Exercise the real Server receive path over a loopback UDP socket."""

    def _free_udp_pair(self):
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server_sock.bind((LOCALHOST, 0))
        client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        return server_sock, client_sock, server_sock.getsockname()

    def testStrictServerDropsCorruptVsaAndHandlesValidPacket(self):
        handled = []
        server = Server(addresses=[], dict=self.dict,
                        hosts={LOCALHOST: RemoteHost(LOCALHOST, SECRET, 'test')},
                        strict_vsa=True)
        server.HandleAuthPacket = lambda pkt: handled.append(pkt)

        server_sock, client_sock, addr = self._free_udp_pair()
        try:
            server.authfds = [server_sock]
            server._realauthfds = [server_sock.fileno()]
            server._fdmap = {server_sock.fileno(): server_sock}

            corrupt = build_packet(vsa_attribute(
                vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')))
            client_sock.sendto(corrupt, addr)
            # the Run loop would catch PacketError and log the drop;
            # _ProcessInput lets it propagate to the caller
            with self.assertRaises(packet.VsaDecodeError):
                server._ProcessInput(server_sock)
            self.assertEqual(handled, [])

            valid = packet.AuthPacket(
                secret=SECRET, dict=self.dict, Test_String='alice')
            client_sock.sendto(valid.RequestPacket(), addr)
            server._ProcessInput(server_sock)
            self.assertEqual(len(handled), 1)
            self.assertEqual(handled[0]['Test-String'], ['alice'])
            self.assertTrue(handled[0].strict_vsa)
        finally:
            client_sock.close()
            server_sock.close()

    def testTransparentServerAcceptsCorruptVsaPacket(self):
        handled = []
        server = Server(addresses=[], dict=self.dict,
                        hosts={LOCALHOST: RemoteHost(LOCALHOST, SECRET, 'test')},
                        strict_vsa=False)
        server.HandleAuthPacket = lambda pkt: handled.append(pkt)

        server_sock, client_sock, addr = self._free_udp_pair()
        try:
            server.authfds = [server_sock]
            server._realauthfds = [server_sock.fileno()]
            server._fdmap = {server_sock.fileno(): server_sock}

            corrupt = build_packet(vsa_attribute(
                vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')))
            client_sock.sendto(corrupt, addr)
            server._ProcessInput(server_sock)
            self.assertEqual(len(handled), 1)
            # the corrupt VSA arrived as the raw attribute 26 blob
            self.assertEqual(handled[0][26],
                             [vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')])
        finally:
            client_sock.close()
            server_sock.close()


class StrictVsaAsyncProtocolTests(StrictVsaTestBase):
    """The asyncio protocol forwards the server flag to its decoders."""

    def _protocol(self, strict_vsa):
        handled = []
        server_stub = type('Server', (), {})()
        server_stub.dict = self.dict
        server_stub.debug = False
        server_stub.enable_pkt_verify = True
        server_stub.enforce_ma = False
        server_stub.strict_vsa = strict_vsa
        protocol = DatagramProtocolServer(
            LOCALHOST, 1812, logging.getLogger('pyrad-test-strict'),
            server_stub, ServerType.Auth,
            {'0.0.0.0': RemoteHost('0.0.0.0', SECRET, 'any')},
            lambda protocol, req, addr: handled.append(req))
        return protocol, handled

    def testAsyncStrictProtocolDropsCorruptVsa(self):
        protocol, handled = self._protocol(True)
        raw = build_packet(vsa_attribute(
            vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')))
        # datagram_received logs and swallows decode errors itself
        protocol.datagram_received(raw, (LOCALHOST, 12345))
        self.assertEqual(handled, [])

    def testAsyncStrictProtocolHandlesValidVsa(self):
        protocol, handled = self._protocol(True)
        pkt = packet.AuthPacket(secret=SECRET, dict=self.dict,
                                Test_String='alice',
                                **{'Simplon-String': 'ok'})
        protocol.datagram_received(pkt.RequestPacket(), (LOCALHOST, 12345))
        self.assertEqual(len(handled), 1)
        self.assertEqual(handled[0]['Test-String'], ['alice'])
        self.assertEqual(handled[0]['Simplon-String'], ['ok'])
        self.assertTrue(handled[0].strict_vsa)

    def testAsyncTransparentProtocolKeepsCorruptVsa(self):
        protocol, handled = self._protocol(False)
        vsa = vendor_vsa(VENDOR_SIMPLON, b'\x01\x00')
        raw = build_packet(vsa_attribute(vsa))
        protocol.datagram_received(raw, (LOCALHOST, 12345))
        self.assertEqual(len(handled), 1)
        self.assertEqual(handled[0][26], [vsa])


if __name__ == '__main__':
    unittest.main()
