using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Kisib
{
    // Root-cause checks for bloc rules that used to distrust Windows and ordinary HTTPS certificates.
    internal static class CertProtectionVerification
    {
        internal static void Run(string directory, Action<bool, string> check)
        {
            WhoIsWho.SourceDirectory = directory;
            TrustCategories.ProtectionSnapshot = null;

            CertificateRecord thawte = Root("Thawte Timestamping CA", "Thawte", "ZA", "thawte");
            CertificateRecord msRoot = Root("Microsoft Root Certificate Authority", null, null, "msroot");
            msRoot.Subject = "CN=Microsoft Root Certificate Authority, DC=microsoft, DC=com";
            msRoot.Issuer = msRoot.Subject;
            CertificateRecord stamp = Root("Microsoft Time Stamp Root Certificate Authority 2014", "Microsoft Corporation", "US", "stamp");
            CertificateRecord globalsign = Root("GlobalSign Root CA", "GlobalSign nv-sa", "BE", "globalsign");
            CertificateRecord usertrust = Root("USERTrust RSA Certification Authority", "The USERTRUST Network", "US", "usertrust");
            CertificateRecord baltimore = Root("Baltimore CyberTrust Root", "Baltimore", "IE", "baltimore");
            CertificateRecord authenticode = Root("Microsoft Authenticode(tm) Root Authority", "MSFT", "US", "auth");
            CertificateRecord unrelated = Root("Example Country CA", "Example CA Ltd", "IN", "in-ca");

            check(TrustCategories.ProtectedBy(thawte) == "Windows essentials", "Thawte Timestamping CA stays protected from a BRICS bloc rule");
            check(TrustCategories.ProtectedBy(msRoot) == "Windows essentials", "Microsoft Root Certificate Authority stays protected without O=Microsoft Corporation");
            check(TrustCategories.ProtectedBy(stamp) == "Windows essentials", "Microsoft Time Stamp Root 2014 stays protected");
            check(TrustCategories.ProtectedBy(globalsign) == "Windows essentials", "GlobalSign Root CA stays protected so ordinary HTTPS keeps working");
            check(TrustCategories.ProtectedBy(usertrust) == "Windows essentials", "USERTrust RSA stays protected so Sectigo HTTPS keeps working");
            check(TrustCategories.ProtectedBy(baltimore) == "Windows essentials", "Baltimore CyberTrust Root stays protected despite C=IE");
            check(TrustCategories.ProtectedBy(authenticode) == "Windows essentials", "Microsoft Authenticode root stays protected with O=MSFT");
            check(TrustCategories.ProtectedBy(unrelated) == null, "An unrelated country CA is not treated as a Windows essential");

            CertificateRecord pca = Child("Microsoft Time-Stamp PCA 2010", "Microsoft Corporation", "US", stamp, "pca");
            check(TrustCategories.ProtectedBy(pca) == "Windows essentials", "A Microsoft timestamp CA one hop under a protected root stays protected");

            CertificateRecord deep = Child("DigiCert SHA2 Assured ID Code Signing CA", "DigiCert Inc", "US",
                Child("DigiCert Assured ID CA-1", "DigiCert Inc", "US", Root("DigiCert Assured ID Root CA", "DigiCert Inc", "US", "assured"), "assured-ca"), "codesign");
            Snapshot chain = SnapshotOf(deep, deepIssuer(deep), Root("DigiCert Assured ID Root CA", "DigiCert Inc", "US", "assured"));
            chain.Paths = TrustGraph.Build(chain);
            check(TrustCategories.ProtectedBy(deep, chain) == "Windows essentials", "A code-signing CA two hops under a protected root stays protected");

            CertificateRecord leafIssuedByBe = Child("www.example.test", "Example Inc", "US", globalsign, "leaf-be");
            Snapshot groupsSnap = SnapshotOf(globalsign, leafIssuedByBe, unrelated);
            GroupsRoot groups = GroupCatalog.Build(groupsSnap, directory);
            check(groups.Error == null, "Country and owner lists load for bloc matching");
            GroupNode crowns = groups.Tags.FirstOrDefault(g => g.Label == "👑");
            GroupNode eu = groups.Tags.FirstOrDefault(g => g.Label == "🏛️");
            GroupNode belgium = groups.Countries.FirstOrDefault(g => g.Key == "country:BE");
            check(crowns != null && crowns.Members.Contains(globalsign.Identity), "GlobalSign Root CA with subject C=BE still belongs to the crowns bloc");
            check(eu != null && eu.Members.Contains(globalsign.Identity), "GlobalSign Root CA with subject C=BE still belongs to the EU bloc");
            check(belgium != null && belgium.Members.Contains(leafIssuedByBe.Identity), "A certificate issued by a Belgian CA is still listed under Belgium");
            check(crowns == null || !crowns.Members.Contains(leafIssuedByBe.Identity), "Issuer C=BE alone does not put a US certificate into the crowns bloc");
            check(eu == null || !eu.Members.Contains(leafIssuedByBe.Identity), "Issuer C=BE alone does not put a US certificate into the EU bloc");
            GroupNode europe = groups.Continents.FirstOrDefault(g => g.Label == "Europe");
            check(europe == null || !europe.Members.Contains(leafIssuedByBe.Identity), "Issuer C=BE alone does not put a US certificate onto the Europe continent");
            GroupNode bric = groups.Tags.FirstOrDefault(g => g.Label == "🧱");
            check(bric != null && bric.Members.Contains(unrelated.Identity), "Subject C=IN still belongs to the BRICS bloc");

            Snapshot blocked = SnapshotOf(thawte, globalsign, unrelated);
            MarkBlocked(blocked, thawte);
            MarkBlocked(blocked, globalsign);
            MarkBlocked(blocked, unrelated);
            blocked.KisibBlockedSha1.Add(thawte.Sha1);
            List<CertificateRecord> caught = RuleRunner.CaughtProtected(blocked);
            check(caught.Any(c => c.Sha1 == thawte.Sha1) && caught.Any(c => c.Sha1 == globalsign.Sha1), "Healing picks up blocked Windows and HTTPS roots even without this copy's block history");
            check(!caught.Any(c => c.Sha1 == unrelated.Sha1), "Healing leaves an unrelated blocked country CA alone");
        }

        private static CertificateRecord deepIssuer(CertificateRecord deep)
        {
            return Child("DigiCert Assured ID CA-1", "DigiCert Inc", "US", Root("DigiCert Assured ID Root CA", "DigiCert Inc", "US", "assured"), "assured-ca");
        }

        private static CertificateRecord Root(string cn, string org, string country, string id)
        {
            string subject = "CN=" + cn + (org == null ? "" : ", O=" + org) + (country == null ? "" : ", C=" + country);
            return new CertificateRecord
            {
                Identity = id, Sha1 = id, Sha256 = id, SpkiSha256 = id + "-key", Der = new byte[] { 0x30, 0x00 },
                Subject = subject, Issuer = subject, SubjectCn = cn, SubjectOrganization = org, SubjectCountry = country,
                IssuerCn = cn, IssuerOrganization = org, IssuerCountry = country
            };
        }

        private static CertificateRecord Child(string cn, string org, string country, CertificateRecord issuer, string id)
        {
            string subject = "CN=" + cn + (org == null ? "" : ", O=" + org) + (country == null ? "" : ", C=" + country);
            return new CertificateRecord
            {
                Identity = id, Sha1 = id, Sha256 = id, SpkiSha256 = id + "-key", Der = new byte[] { 0x30, 0x00 },
                Subject = subject, Issuer = issuer.Subject, SubjectCn = cn, SubjectOrganization = org, SubjectCountry = country,
                IssuerCn = issuer.SubjectCn, IssuerOrganization = issuer.SubjectOrganization, IssuerCountry = issuer.SubjectCountry
            };
        }

        private static Snapshot SnapshotOf(params CertificateRecord[] certs)
        {
            Snapshot snapshot = new Snapshot();
            StoreLocation machine = new StoreLocation { Name = "LOCAL_MACHINE" };
            SystemStore root = new SystemStore { Name = "Root", Path = @"LOCAL_MACHINE\Root" };
            PhysicalStore rootDefault = new PhysicalStore { Name = ".Default", Path = @"LOCAL_MACHINE\Root\.Default" };
            root.PhysicalStores.Add(rootDefault); machine.Stores.Add(root); snapshot.Locations.Add(machine);
            foreach (CertificateRecord cert in certs)
            {
                cert.FoundIn.Add(rootDefault.Path);
                snapshot.Certificates[cert.Identity] = cert;
            }
            return snapshot;
        }

        private static void MarkBlocked(Snapshot snapshot, CertificateRecord cert)
        {
            StoreLocation machine = snapshot.Locations[0];
            SystemStore disallowed = machine.Stores.FirstOrDefault(s => s.Name == "Disallowed");
            if (disallowed == null)
            {
                disallowed = new SystemStore { Name = "Disallowed", Path = @"LOCAL_MACHINE\Disallowed" };
                PhysicalStore physical = new PhysicalStore { Name = ".Default", Path = @"LOCAL_MACHINE\Disallowed\.Default" };
                disallowed.PhysicalStores.Add(physical); machine.Stores.Add(disallowed);
            }
            cert.FoundIn.Add(@"LOCAL_MACHINE\Disallowed\.Default");
        }
    }
}
