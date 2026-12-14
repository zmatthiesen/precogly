"""Tests for org-scoped IsSecurityTeam permission (R-02 fix)."""

from datetime import timedelta

from allauth.account.models import EmailAddress
from django.contrib.auth import get_user_model
from django.test import RequestFactory, TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from apps.core.permissions import IsSecurityTeam
from apps.organizations.models import (
    BusinessUnit,
    Organization,
    OrganizationMember,
    Team,
    TeamInvitation,
    TeamMembership,
)
from apps.organizations.utils import check_and_accept_invitations_on_login
from apps.threat_models.models import ThreatModel

User = get_user_model()


class IsSecurityTeamObjectPermissionTests(TestCase):
    """Verify IsSecurityTeam enforces org-scoped role checks at object level."""

    @classmethod
    def setUpTestData(cls):
        cls.factory = RequestFactory()
        cls.permission = IsSecurityTeam()

        cls.org_a = Organization.objects.create(name="Org A", domain="org-a.test")
        cls.org_b = Organization.objects.create(name="Org B", domain="org-b.test")

        cls.user_sec_a = User.objects.create_user(
            username="sec_a", email="sec_a@example.com", password="testpass123"
        )
        OrganizationMember.objects.create(
            organization=cls.org_a, user=cls.user_sec_a, role="security_team"
        )
        OrganizationMember.objects.create(
            organization=cls.org_b, user=cls.user_sec_a, role="member"
        )

        cls.user_sec_b = User.objects.create_user(
            username="sec_b", email="sec_b@example.com", password="testpass123"
        )
        OrganizationMember.objects.create(
            organization=cls.org_b, user=cls.user_sec_b, role="security_team"
        )

        cls.user_member = User.objects.create_user(
            username="member", email="member@example.com", password="testpass123"
        )
        OrganizationMember.objects.create(
            organization=cls.org_a, user=cls.user_member, role="member"
        )

        cls.bu_a = BusinessUnit.objects.create(
            organization=cls.org_a, name="BU in Org A", code="bu-a"
        )
        cls.bu_b = BusinessUnit.objects.create(
            organization=cls.org_b, name="BU in Org B", code="bu-b"
        )

    def _make_patch_request(self, user):
        request = self.factory.patch("/fake/")
        request.user = user
        return request

    def _make_get_request(self, user):
        request = self.factory.get("/fake/")
        request.user = user
        return request

    def test_has_permission_allows_security_team_in_any_org(self):
        request = self._make_patch_request(self.user_sec_a)
        self.assertTrue(self.permission.has_permission(request, None))

    def test_has_permission_allows_member_with_personal_workspace(self):
        """Users get a personal workspace with security_team role via signal,
        so has_permission passes — org scoping happens at object level."""
        request = self._make_patch_request(self.user_member)
        self.assertTrue(self.permission.has_permission(request, None))

    def test_has_permission_allows_safe_methods(self):
        request = self._make_get_request(self.user_member)
        self.assertTrue(self.permission.has_permission(request, None))

    def test_object_permission_allows_security_team_in_same_org(self):
        request = self._make_patch_request(self.user_sec_a)
        self.assertTrue(self.permission.has_object_permission(request, None, self.bu_a))

    def test_object_permission_denies_security_team_in_different_org(self):
        """R-02: security_team in Org A must NOT write to Org B objects."""
        request = self._make_patch_request(self.user_sec_a)
        self.assertFalse(
            self.permission.has_object_permission(request, None, self.bu_b)
        )

    def test_object_permission_allows_security_team_in_target_org(self):
        request = self._make_patch_request(self.user_sec_b)
        self.assertTrue(self.permission.has_object_permission(request, None, self.bu_b))

    def test_object_permission_allows_safe_methods_for_anyone(self):
        request = self._make_get_request(self.user_member)
        self.assertTrue(self.permission.has_object_permission(request, None, self.bu_b))

    def test_object_permission_denies_plain_member_write(self):
        request = self._make_patch_request(self.user_member)
        self.assertFalse(
            self.permission.has_object_permission(request, None, self.bu_a)
        )

    def test_cross_org_member_management_blocked(self):
        """security_team in Org A cannot modify Org B's member records."""
        member_b = OrganizationMember.objects.filter(
            organization=self.org_b, user=self.user_sec_b
        ).first()
        request = self._make_patch_request(self.user_sec_a)
        self.assertFalse(self.permission.has_object_permission(request, None, member_b))


class TenantBoundaryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Managed")
        cls.foreign = Organization.objects.create(name="Foreign")
        cls.admin = User.objects.create_user(username="admin-a", email="admin@a.test")
        cls.member = User.objects.create_user(
            username="member-a", email="member@a.test"
        )
        cls.membership = OrganizationMember.objects.create(
            organization=cls.org, user=cls.member
        )
        OrganizationMember.objects.create(
            organization=cls.org, user=cls.admin, role="security_team"
        )
        cls.team = Team.objects.create(organization=cls.org, name="Team")
        cls.model = ThreatModel.objects.create(
            organization=cls.org, owning_team=cls.team, name="Owned model"
        )
        cls.foreign_model = ThreatModel.objects.create(
            organization=cls.foreign, name="Private model"
        )

    def setUp(self):
        self.api = APIClient()
        self.api.force_authenticate(self.admin)

    def test_membership_creation_requires_destination_administration(self):
        response = self.api.post(
            "/api/memberships/",
            {
                "organization": self.foreign.pk,
                "user": self.admin.pk,
                "role": "security_team",
            },
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(self.foreign.members.filter(user=self.admin).exists())
        new_member = User.objects.create_user(username="new-member")
        response = self.api.post(
            "/api/memberships/",
            {
                "organization": self.org.pk,
                "user": new_member.pk,
                "role": "member",
            },
        )
        self.assertEqual(response.status_code, 201)

    def test_membership_cannot_be_moved_or_assigned_to_another_user(self):
        new_user = User.objects.create_user(username="replacement-user")
        for payload in ({"organization": self.foreign.pk}, {"user": new_user.pk}):
            response = self.api.patch(
                f"/api/memberships/{self.membership.pk}/", payload
            )
            self.assertEqual(response.status_code, 400)
        self.membership.refresh_from_db()
        self.assertEqual(self.membership.organization, self.org)
        self.assertEqual(self.membership.user, self.member)
        response = self.api.patch(
            f"/api/memberships/{self.membership.pk}/", {"role": "security_team"}
        )
        self.assertEqual(response.status_code, 200)

    def test_share_creation_and_retargeting_check_model_write_access(self):
        response = self.api.post(
            "/api/magic-links/", {"threat_model": self.foreign_model.pk}
        )
        self.assertEqual(response.status_code, 404)
        response = self.api.post("/api/magic-links/", {"threat_model": self.model.pk})
        self.assertEqual(response.status_code, 201)
        link_id = response.data["id"]
        response = self.api.patch(
            f"/api/magic-links/{link_id}/", {"threat_model": self.foreign_model.pk}
        )
        self.assertEqual(response.status_code, 404)

    def test_team_viewer_cannot_issue_or_revoke_share_links(self):
        response = self.api.post("/api/magic-links/", {"threat_model": self.model.pk})
        link_id = response.data["id"]
        self.api.force_authenticate(self.member)
        membership = TeamMembership.objects.create(
            team=self.team, user=self.member, role="viewer"
        )
        response = self.api.post("/api/magic-links/", {"threat_model": self.model.pk})
        self.assertEqual(response.status_code, 403)
        response = self.api.post(f"/api/magic-links/{link_id}/revoke/")
        self.assertEqual(response.status_code, 403)
        membership.role = "member"
        membership.save()
        response = self.api.post("/api/magic-links/", {"threat_model": self.model.pk})
        self.assertEqual(response.status_code, 201)

    def test_new_account_is_isolated_from_primary_organization(self):
        Organization.objects.filter(is_primary=True).update(is_primary=False)
        self.org.is_primary = True
        self.org.save()
        user = User.objects.create_user(username="uninvited", email="new@example.test")
        self.assertFalse(self.org.members.filter(user=user).exists())
        self.assertEqual(user.organization_memberships.count(), 1)
        self.assertEqual(user.organization_memberships.get().role, "security_team")

    def test_invitation_auto_acceptance_requires_verified_exact_email(self):
        invitation = TeamInvitation.objects.create(
            team=self.team,
            email="INVITED@example.test",
            token="invitation-token",
            expires_at=timezone.now() + timedelta(days=1),
        )
        user = User.objects.create_user(
            username="invited", email="invited@example.test"
        )
        self.assertEqual(check_and_accept_invitations_on_login(user), 0)
        EmailAddress.objects.create(
            user=user, email="different@example.test", verified=True
        )
        self.assertEqual(check_and_accept_invitations_on_login(user), 0)
        address = EmailAddress.objects.create(
            user=user, email=user.email, verified=False, primary=True
        )
        self.assertEqual(check_and_accept_invitations_on_login(user), 0)
        self.assertFalse(self.org.members.filter(user=user).exists())
        address.verified = True
        address.save()
        self.assertEqual(check_and_accept_invitations_on_login(user), 1)
        self.assertTrue(self.org.members.filter(user=user).exists())
        invitation.refresh_from_db()
        self.assertEqual(invitation.status, TeamInvitation.Status.ACCEPTED)
