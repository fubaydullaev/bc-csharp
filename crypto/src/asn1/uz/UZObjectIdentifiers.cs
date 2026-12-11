namespace Org.BouncyCastle.Asn1.UZ
{
    /// <summary>
    /// Object identifiers for Uzbekistan O'zMSt 270:2024, 285:2024, and 286:2024 algorithms.
    /// These declarations do not imply that a provider implements every named parameter set.
    /// </summary>
    public static class UZObjectIdentifiers
    {
        public static readonly DerObjectIdentifier Uzbekistan = new DerObjectIdentifier("1.2.860");
        public static readonly DerObjectIdentifier OzMStAlgorithms = Uzbekistan.Branch("3.15.2");

        public static readonly DerObjectIdentifier OzMStSignatureAlgorithms = OzMStAlgorithms.Branch("1");
        public static readonly DerObjectIdentifier OzMSt286Algorithm2 = OzMStSignatureAlgorithms.Branch("2");
        public static readonly DerObjectIdentifier OzMSt286KeyAlgorithm2 = OzMSt286Algorithm2.Branch("1");
        public static readonly DerObjectIdentifier OzMSt286KeyParamA = OzMSt286KeyAlgorithm2.Branch("1");
        public static readonly DerObjectIdentifier OzMSt286KeyParamB = OzMSt286KeyAlgorithm2.Branch("2");
        public static readonly DerObjectIdentifier OzMSt286KeyParamC = OzMSt286KeyAlgorithm2.Branch("3");
        public static readonly DerObjectIdentifier OzMSt286KeyParamD = OzMSt286KeyAlgorithm2.Branch("4");
        public static readonly DerObjectIdentifier OzMSt286KeyParamXchA = OzMSt286KeyAlgorithm2.Branch("5");
        public static readonly DerObjectIdentifier OzMSt286KeyParamXchB = OzMSt286KeyAlgorithm2.Branch("6");
        public static readonly DerObjectIdentifier OzMSt286KeyParamXchC = OzMSt286KeyAlgorithm2.Branch("7");
        public static readonly DerObjectIdentifier OzMSt286SignatureAlgorithm2 = OzMSt286Algorithm2.Branch("2");
        public static readonly DerObjectIdentifier OzMSt286With285Algorithm2 = OzMSt286SignatureAlgorithm2.Branch("2");
        public static readonly DerObjectIdentifier OzMSt286With285ParamTest = OzMSt286With285Algorithm2.Branch("1");
        public static readonly DerObjectIdentifier OzMSt286With285ParamA = OzMSt286With285Algorithm2.Branch("2");
        public static readonly DerObjectIdentifier OzMSt286With285ParamB = OzMSt286With285Algorithm2.Branch("3");
        public static readonly DerObjectIdentifier OzMSt286With285ParamC = OzMSt286With285Algorithm2.Branch("4");
        public static readonly DerObjectIdentifier OzMSt286With285ParamD = OzMSt286With285Algorithm2.Branch("5");

        public static readonly DerObjectIdentifier OzMStCipherAlgorithms = OzMStAlgorithms.Branch("2");
        public static readonly DerObjectIdentifier OzMSt270Algorithm3 = OzMStCipherAlgorithms.Branch("3");
        public static readonly DerObjectIdentifier OzMSt270Algorithm3Params = OzMSt270Algorithm3.Branch("1");
        public static readonly DerObjectIdentifier OzMSt270Algorithm3ParamTest = OzMSt270Algorithm3Params.Branch("0");
        public static readonly DerObjectIdentifier OzMSt270Algorithm3ParamA = OzMSt270Algorithm3Params.Branch("1");

        public static readonly DerObjectIdentifier OzMStDigestAlgorithms = OzMStAlgorithms.Branch("3");
        public static readonly DerObjectIdentifier OzMSt285Algorithm2 = OzMStDigestAlgorithms.Branch("2");
        public static readonly DerObjectIdentifier OzMSt285Algorithm2Params = OzMSt285Algorithm2.Branch("1");
        public static readonly DerObjectIdentifier OzMSt285Algorithm2ParamTest = OzMSt285Algorithm2Params.Branch("0");
        public static readonly DerObjectIdentifier OzMSt285Algorithm2ParamA = OzMSt285Algorithm2Params.Branch("1");
    }
}
