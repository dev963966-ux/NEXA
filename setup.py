#!/usr/bin/env python3
from setuptools import setup

setup(
    name="nexa-scanner",
    version="4.0",
    author="NEXA",
    py_modules=["nexa"],
    entry_points={
        "console_scripts": [
            "nexa=nexa:main",
        ],
    },
    install_requires=[
        "httpx>=0.24.0",
        "rich>=13.0.0",
        "urllib3>=2.0.0",
    ],
    python_requires=">=3.7",
)