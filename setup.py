from setuptools import setup, find_packages

setup(
    name="evm-event-decoder",
    version="0.1.0",
    description="CLI tool to decode raw EVM event logs",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Jerrytriple8",
    url="https://github.com/Jerrytriple8/evm-event-decoder",
    py_modules=["decoder_core", "evdec"],
    install_requires=[
        "web3>=6.0.0",
        "click>=8.0.0",
        "requests>=2.28.0",
        "rich>=13.0.0",
    ],
    entry_points={
        "console_scripts": [
            "evdec=evdec:cli",
        ],
    },
    python_requires=">=3.8",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Topic :: Software Development :: Libraries",
    ],
)
