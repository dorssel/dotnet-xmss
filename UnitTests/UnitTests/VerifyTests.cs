// SPDX-FileCopyrightText: 2024 Frans van Dorsselaer
//
// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using Dorssel.Security.Cryptography;
using Dorssel.Security.Cryptography.Internal;

namespace UnitTests;

[TestClass]
sealed class VerifyTests
{
    static readonly byte[] Message = [42];
    static byte[] PublicKey = [];
    static byte[] Signature = [];
    static byte[] Signature2 = [];

    [ClassInitialize]
    public static async Task ClassInitialize(TestContext testContext)
    {
        _ = testContext;

        using var xmss = new Xmss();
        xmss.GeneratePrivateKey(new MockStateManager(), XmssParameterSet.XMSS_SHA2_10_256, true);
        await xmss.CalculatePublicKeyAsync(null, CancellationToken.None);

        PublicKey = xmss.ExportRfcPublicKey();
        Signature = xmss.Sign(Message);
        Signature2 = xmss.Sign(Message);
    }

    [TestMethod]
    public void Verify()
    {
        using var xmss = new Xmss();
        xmss.ImportRfcPublicKey(PublicKey, out _);

        Assert.IsTrue(xmss.Verify(Message, Signature));
    }

    [TestMethod]
    public void Verify_NoKey()
    {
        using var xmss = new Xmss();

        Assert.ThrowsExactly<InvalidOperationException>(() =>
        {
            _ = xmss.Verify(Message, Signature);
        });
    }

    [TestMethod]
    public void Verify_SignatureWrongLength()
    {
        using var xmss = new Xmss();
        xmss.ImportRfcPublicKey(PublicKey, out _);

        Assert.IsFalse(xmss.Verify(Message, Signature[..^1].AsSpan()));
    }

    [TestMethod]
    public void Verify_SignatureInvalid()
    {
        using var xmss = new Xmss();
        xmss.ImportRfcPublicKey(PublicKey, out _);

        Assert.IsFalse(xmss.Verify([.. Message, 1], Signature));
    }

    [TestMethod]
    public void VerifyStream()
    {
        using var xmss = new Xmss();
        xmss.ImportRfcPublicKey(PublicKey, out _);

        using var stream = new MemoryStream(Message);
        Assert.IsTrue(xmss.Verify(stream, Signature));
    }

    [TestMethod]
    public void VerifyStream_SignatureWrongLength()
    {
        using var xmss = new Xmss();
        xmss.ImportRfcPublicKey(PublicKey, out _);

        using var stream = new MemoryStream(Message);
        Assert.IsFalse(xmss.Verify(stream, Signature[..^1].AsSpan()));
    }

    [TestMethod]
    public void VerifyStream_SignatureInvalid()
    {
        using var xmss = new Xmss();
        xmss.ImportRfcPublicKey(PublicKey, out _);

        using var stream = new MemoryStream([.. Message, 1]);
        Assert.IsFalse(xmss.Verify(stream, Signature));
    }

    [TestMethod]
    public void GetLeafIndexOfSignature()
    {
        using var xmss = new Xmss();
        var leafIndex1 = xmss.GetLeafIndexOfSignature(Signature);
        Assert.IsLessThan(1024u, leafIndex1);
        var leafIndex2 = xmss.GetLeafIndexOfSignature(Signature2);
        Assert.IsLessThan(1024u, leafIndex2);
        Assert.AreNotEqual(leafIndex1, leafIndex2);
    }

    [TestMethod]
    public void GetLeafIndexOfSignature_TooShort()
    {
        using var xmss = new Xmss();
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            _ = xmss.GetLeafIndexOfSignature(Signature.AsSpan(..(Unsafe.SizeOf<XmssSignature>() - 1)));
        });
    }
}
