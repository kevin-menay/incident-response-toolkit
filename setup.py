from setuptools import setup, find_packages

setup(
    name="incident-response-toolkit",
    version="1.0.0",
    author="Kevin Menay",
    author_email="kevinmenay233@gmail.com",
    description="Python-based IT incident response toolkit",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "psutil>=5.9.0",
        "requests>=2.28.0",
        "python-dateutil>=2.8.2",
        "colorama>=0.4.6",
        "tabulate>=0.9.0",
        "jinja2>=3.1.0",
        "netifaces>=0.11.0",
        "dnspython>=2.3.0",
    ],
    extras_require={
        "dev": ["pytest>=7.0", "pytest-cov"],
    },
    entry_points={
        "console_scripts": [
            "irt=irt_cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: System Administrators",
        "Topic :: System :: Systems Administration",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
)
