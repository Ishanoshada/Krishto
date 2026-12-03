from setuptools import find_packages, setup


with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="krishto",
    version="1.0.0",
    author="K.A. Ishan Oshada",
    author_email="ic31908@gmail.com",
    description="Modern, versioned, authenticated encryption for Python",
    long_description=long_description,
    long_description_content_type="text/markdown",
    packages=find_packages(),
    python_requires=">=3.9",
    extras_require={
        "fast": ["cryptography>=42"],
        "dev": ["pytest>=8", "cryptography>=42"],
    },
    entry_points={"console_scripts": ["krishto=krishto.cli:main"]},
    package_data={"krishto": ["py.typed"]},
    keywords=["encryption", "aes-gcm", "chacha20", "vault", "authenticated-encryption"],
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Operating System :: OS Independent",
        "Topic :: Security :: Cryptography",
    ],
)
