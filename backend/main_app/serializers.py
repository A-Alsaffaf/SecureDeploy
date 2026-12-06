"""
serializers.py — replaces Django's UserCreationForm.

Original:  UserCreationForm(request.POST) -> validates form fields, renders <input>s via {{ form.as_p }}
DRF:       SignUpSerializer(data=request.data) -> validates JSON, returns JSON errors React can show
"""
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers


class SignUpSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True)
    password_confirm = serializers.CharField(write_only=True)  # same as UserCreationForm's password2

    class Meta:
        model = User
        fields = ['id', 'username', 'password', 'password_confirm']

    def validate(self, attrs):
        if attrs['password'] != attrs['password_confirm']:
            raise serializers.ValidationError({'password_confirm': ['Passwords do not match.']})
        # Runs the same AUTH_PASSWORD_VALIDATORS as UserCreationForm did
        validate_password(attrs['password'], user=User(username=attrs['username']))
        return attrs

    def create(self, validated_data):
        validated_data.pop('password_confirm')
        # create_user hashes the password before it reaches the auth_user table
        return User.objects.create_user(**validated_data)


class UserSerializer(serializers.ModelSerializer):
    """What React gets back about the logged-in user (replaces {{ user.username }} in templates)."""
    class Meta:
        model = User
        fields = ['id', 'username', 'is_staff', 'date_joined']
